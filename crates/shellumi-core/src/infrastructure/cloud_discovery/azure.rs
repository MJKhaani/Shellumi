use super::*;
use std::collections::HashMap;
use uuid::Uuid;
use zeroize::Zeroizing;

const ARM: &str = "https://management.azure.com";
const NETWORK_VERSION: &str = "2025-05-01";
const COMPUTE_VERSION: &str = "2025-04-01";
const MAX_NETWORK_OBJECTS: usize = 8192;

fn azure_uuid(value: &str) -> Result<Uuid, CloudDiscoveryError> {
    Uuid::parse_str(value)
        .ok()
        .filter(|id| !id.is_nil())
        .ok_or(CloudDiscoveryError::InvalidInput)
}

fn list_url(
    subscription: Uuid,
    provider: &str,
    resource: &str,
    version: &str,
) -> Result<Url, CloudDiscoveryError> {
    Url::parse(&format!(
        "{ARM}/subscriptions/{subscription}/providers/{provider}/{resource}?api-version={version}"
    ))
    .map_err(|_| CloudDiscoveryError::InvalidInput)
}

async fn access_token(
    client: &Client,
    tenant: &str,
    client_id: &str,
    secret: &str,
) -> Result<Zeroizing<String>, CloudDiscoveryError> {
    let tenant = azure_uuid(tenant)?;
    let client_id = azure_uuid(client_id)?.to_string();
    if !valid_secret(secret) {
        return Err(CloudDiscoveryError::InvalidInput);
    }
    let url = format!("https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token");
    let response = client
        .post(url)
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", &client_id),
            ("client_secret", secret),
            ("scope", "https://management.azure.com/.default"),
        ])
        .send()
        .await
        .map_err(transport_failure)?;
    if response.status() == StatusCode::BAD_REQUEST {
        return Err(CloudDiscoveryError::Authentication);
    }
    if !response.status().is_success() {
        return Err(status_failure(response.status()));
    }
    #[derive(serde::Deserialize)]
    struct Token {
        access_token: String,
        token_type: String,
    }
    let decoded: Token = serde_json::from_slice(&limited_body(response).await?)
        .map_err(|_| CloudDiscoveryError::UnexpectedResponse)?;
    let access_token = Zeroizing::new(decoded.access_token);
    if !decoded.token_type.eq_ignore_ascii_case("bearer") || access_token.is_empty() {
        return Err(CloudDiscoveryError::UnexpectedResponse);
    }
    Ok(access_token)
}

async fn list(
    client: &Client,
    first: Url,
    token: &str,
    max: usize,
) -> Result<Vec<Value>, CloudDiscoveryError> {
    let mut guard = PageGuard::default();
    let mut url = first.clone();
    let mut results = Vec::new();
    loop {
        guard.visit(url.as_str())?;
        let mut data = fetch_json(bearer(client, url, token)?, &mut guard).await?;
        let array = data["value"]
            .as_array_mut()
            .ok_or(CloudDiscoveryError::UnexpectedResponse)?;
        if results.len() + array.len() > max {
            return Err(CloudDiscoveryError::Limit);
        }
        results.append(array);
        match next_link(&data["nextLink"])? {
            Some(raw) => url = continuation(&first, raw)?,
            None => return Ok(results),
        }
    }
}

fn resource_map(resources: &[Value]) -> Result<HashMap<String, &Value>, CloudDiscoveryError> {
    let mut map = HashMap::new();
    for resource in resources {
        let id = required_str(resource, "id")?.to_ascii_lowercase();
        if map.insert(id, resource).is_some_and(|old| old != resource) {
            return Err(CloudDiscoveryError::UnexpectedResponse);
        }
    }
    Ok(map)
}

fn interface_ids(vm: &Value) -> impl Iterator<Item = &str> {
    vm.pointer("/properties/networkProfile/networkInterfaces")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|reference| reference["id"].as_str())
}

fn ip_configurations(nic: &Value) -> impl Iterator<Item = &Value> {
    nic.pointer("/properties/ipConfigurations")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| entry.get("properties"))
}

fn public_ip_id(properties: &Value) -> Option<&str> {
    properties
        .pointer("/publicIPAddress/id")
        .and_then(Value::as_str)
}

fn convert(
    vms: &[Value],
    interfaces: &HashMap<String, &Value>,
    public_ips: &HashMap<String, &Value>,
) -> Result<Vec<CloudInstance>, CloudDiscoveryError> {
    let mut results = Inventory::default();
    for vm in vms {
        let id = required_str(vm, "id")?;
        let mut row = CloudInstance::new(
            format!("azure:{}", id.to_ascii_lowercase()),
            required_str(vm, "name")?.to_owned(),
        );
        let props = &vm["properties"];
        row.location = string(vm, "location");
        row.instance_type = string(&props["hardwareProfile"], "vmSize");
        row.suggested_username = string(&props["osProfile"], "adminUsername");
        row.os = match props
            .pointer("/storageProfile/osDisk/osType")
            .and_then(Value::as_str)
        {
            Some(os) if os.eq_ignore_ascii_case("Windows") => CloudGuestOs::Windows,
            Some(os) if os.eq_ignore_ascii_case("Linux") => CloudGuestOs::Linux,
            _ => CloudGuestOs::Unknown,
        };
        row.state = props
            .pointer("/instanceView/statuses")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|status| status["code"].as_str())
            .find_map(|code| code.strip_prefix("PowerState/"))
            .map(str::to_owned);
        for id in interface_ids(vm) {
            if let Some(nic) = interfaces.get(&id.to_ascii_lowercase()) {
                for config in ip_configurations(nic) {
                    row.add_address(false, config["privateIPAddress"].as_str())?;
                    let public = public_ip_id(config)
                        .and_then(|id| public_ips.get(&id.to_ascii_lowercase()))
                        .and_then(|ip| ip.pointer("/properties/ipAddress"))
                        .and_then(Value::as_str);
                    row.add_address(true, public)?;
                }
            }
        }
        if let Some(tags) = vm["tags"].as_object() {
            row.tags.extend(
                tags.iter()
                    .filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_owned()))),
            );
        }
        results.insert(row)?;
    }
    Ok(results.finish())
}

pub(super) async fn discover(
    client: &Client,
    subscription: &str,
    auth: AzureAuth<'_>,
) -> Result<Vec<CloudInstance>, CloudDiscoveryError> {
    let subscription = azure_uuid(subscription)?;
    let issued;
    let token = match auth {
        AzureAuth::AccessToken(token) => token,
        AzureAuth::ClientCredentials {
            tenant_id,
            client_id,
            client_secret,
        } => {
            issued = access_token(client, tenant_id, client_id, client_secret).await?;
            issued.as_str()
        }
    };
    let vms = list(
        client,
        list_url(
            subscription,
            "Microsoft.Compute",
            "virtualMachines",
            COMPUTE_VERSION,
        )?,
        token,
        MAX_INSTANCES,
    )
    .await?;
    let relevant_nics: HashSet<_> = vms
        .iter()
        .flat_map(interface_ids)
        .map(str::to_ascii_lowercase)
        .collect();
    if relevant_nics.is_empty() {
        return convert(&vms, &HashMap::new(), &HashMap::new());
    }
    let mut nics = list(
        client,
        list_url(
            subscription,
            "Microsoft.Network",
            "networkInterfaces",
            NETWORK_VERSION,
        )?,
        token,
        MAX_NETWORK_OBJECTS,
    )
    .await?;
    nics.retain(|nic| {
        nic["id"]
            .as_str()
            .is_some_and(|id| relevant_nics.contains(&id.to_ascii_lowercase()))
    });
    let interfaces = resource_map(&nics)?;
    let relevant_public: HashSet<_> = nics
        .iter()
        .flat_map(ip_configurations)
        .filter_map(public_ip_id)
        .map(str::to_ascii_lowercase)
        .collect();
    if relevant_public.is_empty() {
        return convert(&vms, &interfaces, &HashMap::new());
    }
    let mut addresses = list(
        client,
        list_url(
            subscription,
            "Microsoft.Network",
            "publicIPAddresses",
            NETWORK_VERSION,
        )?,
        token,
        MAX_NETWORK_OBJECTS,
    )
    .await?;
    addresses.retain(|ip| {
        ip["id"]
            .as_str()
            .is_some_and(|id| relevant_public.contains(&id.to_ascii_lowercase()))
    });
    convert(&vms, &interfaces, &resource_map(&addresses)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn arm_inventory_joins_interfaces_without_guessing_endpoints_or_power_state() {
        let vms = [
            json!({
                "id":"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm",
                "name":"example", "properties":{
                    "storageProfile":{"osDisk":{"osType":"Windows"}},
                    "osProfile":{"adminUsername":"operator"},
                    "networkProfile":{"networkInterfaces":[{"id":"/interfaces/NIC1"}]}
                }
            }),
            json!({"id":"/other", "name":"missing"}),
        ];
        let nics = [
            json!({"id":"/interfaces/nic1", "properties":{"ipConfigurations":[
                {"properties":{"privateIPAddress":"10.1.0.3","publicIPAddress":{"id":"/addresses/pip"}}}
            ]}}),
        ];
        let ips = [json!({"id":"/addresses/PIP","properties":{"ipAddress":"192.0.2.13"}})];
        let result = convert(
            &vms,
            &resource_map(&nics).unwrap(),
            &resource_map(&ips).unwrap(),
        )
        .unwrap();
        let row = result.iter().find(|r| r.name == "example").unwrap();
        assert_eq!(row.os, CloudGuestOs::Windows);
        assert_eq!(row.suggested_username.as_deref(), Some("operator"));
        assert!(row.state.is_none());
        assert_eq!(row.private_ips, vec!["10.1.0.3".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            row.public_ips,
            vec!["192.0.2.13".parse::<IpAddr>().unwrap()]
        );
        let missing = result.iter().find(|r| r.name == "missing").unwrap();
        assert!(missing.public_ips.is_empty() && missing.private_ips.is_empty());
    }
}
