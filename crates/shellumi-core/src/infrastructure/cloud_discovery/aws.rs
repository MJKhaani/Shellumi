use super::*;
use ring::hmac;
use roxmltree::Node;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use zeroize::Zeroizing;

const CONTENT_TYPE: &str = "application/x-www-form-urlencoded; charset=utf-8";

fn ec2_host(region: &str) -> Result<String, CloudDiscoveryError> {
    let parts: Vec<_> = region.split('-').collect();
    if region.len() > 32
        || parts.len() < 3
        || parts[0].len() != 2
        || !parts[..parts.len() - 1]
            .iter()
            .all(|x| !x.is_empty() && x.bytes().all(|b| b.is_ascii_lowercase()))
        || !parts
            .last()
            .is_some_and(|x| x.len() == 1 && x.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(CloudDiscoveryError::InvalidInput);
    }
    let suffix = if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    };
    Ok(format!("ec2.{region}.{suffix}"))
}

struct SigningContext<'a> {
    host: &'a str,
    region: &'a str,
    key_id: &'a str,
    secret: &'a str,
    token: Option<&'a str>,
}

fn sign(context: &SigningContext<'_>, stamp: &str, payload_hash: &str) -> String {
    let SigningContext {
        host,
        region,
        key_id,
        secret,
        token,
    } = *context;
    let day = &stamp[..8];
    let mut headers = Zeroizing::new(format!(
        "content-type:{CONTENT_TYPE}\nhost:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{stamp}\n"
    ));
    let mut names = "content-type;host;x-amz-content-sha256;x-amz-date".to_owned();
    if let Some(t) = token {
        headers.push_str("x-amz-security-token:");
        headers.push_str(t);
        headers.push('\n');
        names.push_str(";x-amz-security-token");
    }
    let canonical = Zeroizing::new(format!(
        "POST\n/\n\n{headers}\n{names}\n{payload_hash}",
        headers = headers.as_str()
    ));
    let scope = format!("{day}/{region}/ec2/aws4_request");
    let input = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    fn derive(key: &[u8], input: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(
            hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), input)
                .as_ref()
                .to_vec(),
        )
    }
    let seed = Zeroizing::new(format!("AWS4{secret}"));
    let key = derive(seed.as_bytes(), day.as_bytes());
    let key = derive(&key, region.as_bytes());
    let key = derive(&key, b"ec2");
    let key = derive(&key, b"aws4_request");
    let signature = hex::encode(derive(&key, input.as_bytes()).as_slice());
    format!("AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={names}, Signature={signature}")
}

fn timestamp(now: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

fn body(cursor: &str) -> String {
    let mut form = url::form_urlencoded::Serializer::new(String::new());
    form.append_pair("Action", "DescribeInstances")
        .append_pair("Version", "2016-11-15")
        .append_pair("MaxResults", "100");
    if !cursor.is_empty() {
        form.append_pair("NextToken", cursor);
    }
    form.finish()
}

async fn request(
    client: &Client,
    authority: &Url,
    context: &SigningContext<'_>,
    cursor: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CloudDiscoveryError> {
    let body = body(cursor);
    let stamp = timestamp(OffsetDateTime::now_utc());
    let payload_hash = hex::encode(Sha256::digest(&body));
    let mut authorization =
        reqwest::header::HeaderValue::from_str(&sign(context, &stamp, &payload_hash))
            .map_err(|_| CloudDiscoveryError::InvalidInput)?;
    authorization.set_sensitive(true);
    let mut request = client
        .post(authority.clone())
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::CONTENT_TYPE, CONTENT_TYPE)
        .header("x-amz-date", stamp)
        .header("x-amz-content-sha256", payload_hash)
        .body(body);
    if let Some(token) = context.token {
        let mut value = reqwest::header::HeaderValue::from_str(token)
            .map_err(|_| CloudDiscoveryError::InvalidInput)?;
        value.set_sensitive(true);
        request = request.header("x-amz-security-token", value);
    }
    let response = request.send().await.map_err(transport_failure)?;
    if response.status().is_success() {
        return limited_body(response).await;
    }
    let status = response.status();
    if !matches!(status.as_u16(), 400 | 401 | 403 | 429 | 503) {
        return Err(status_failure(status));
    }
    let bytes = limited_body(response).await?;
    let doc = std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| roxmltree::Document::parse(s).ok());
    let code = doc
        .as_ref()
        .and_then(|doc| {
            doc.root_element()
                .descendants()
                .find(|n| n.has_tag_name("Code"))
        })
        .and_then(|n| n.text());
    Err(match code {
        Some(
            "AuthFailure"
            | "InvalidClientTokenId"
            | "InvalidAccessKeyId"
            | "ExpiredToken"
            | "ExpiredTokenException"
            | "SignatureDoesNotMatch"
            | "RequestExpired"
            | "UnrecognizedClientException",
        ) => CloudDiscoveryError::Authentication,
        Some("UnauthorizedOperation" | "AccessDenied" | "AccessDeniedException") => {
            CloudDiscoveryError::PermissionDenied
        }
        Some("RequestLimitExceeded" | "Throttling" | "ThrottlingException") => {
            CloudDiscoveryError::RateLimited
        }
        _ => status_failure(status),
    })
}

pub(super) async fn discover(
    client: &Client,
    region: &str,
    key_id: &str,
    secret: &str,
    token: Option<&str>,
) -> Result<Vec<CloudInstance>, CloudDiscoveryError> {
    let host = ec2_host(region)?;
    if !(16..=128).contains(&key_id.len())
        || !key_id.bytes().all(|b| b.is_ascii_alphanumeric())
        || !valid_secret(secret)
        || !secret.bytes().all(|b| b.is_ascii_graphic())
        || token.is_some_and(|t| !valid_secret(t) || !t.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(CloudDiscoveryError::InvalidInput);
    }
    let url =
        Url::parse(&format!("https://{host}/")).map_err(|_| CloudDiscoveryError::InvalidInput)?;
    let context = SigningContext {
        host: &host,
        region,
        key_id,
        secret,
        token,
    };
    let mut pages = PageGuard::default();
    let mut inventory = Inventory::default();
    let mut cursor = String::new();
    loop {
        pages.visit(&cursor)?;
        let bytes = request(client, &url, &context, &cursor).await?;
        pages.add_bytes(bytes.len())?;
        match parse_page(&bytes, region, &mut inventory)? {
            Some(next) => cursor = next,
            None => return Ok(inventory.finish()),
        }
    }
}

fn child<'a, 'b>(node: Node<'a, 'b>, name: &str) -> Option<Node<'a, 'b>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn at<'a>(node: Node<'a, '_>, name: &str) -> Option<&'a str> {
    child(node, name)
        .and_then(|n| n.text())
        .filter(|s| !s.is_empty())
}

fn items<'a, 'b>(node: Node<'a, 'b>, name: &str) -> impl Iterator<Item = Node<'a, 'b>> {
    child(node, name).into_iter().flat_map(|set| {
        set.children()
            .filter(|n| n.is_element() && n.tag_name().name() == "item")
    })
}

fn parse_page(
    bytes: &[u8],
    region: &str,
    inventory: &mut Inventory,
) -> Result<Option<String>, CloudDiscoveryError> {
    let text = std::str::from_utf8(bytes).map_err(|_| CloudDiscoveryError::UnexpectedResponse)?;
    let xml =
        roxmltree::Document::parse(text).map_err(|_| CloudDiscoveryError::UnexpectedResponse)?;
    let root = xml.root_element();
    if root.tag_name().name() != "DescribeInstancesResponse"
        || child(root, "reservationSet").is_none()
    {
        return Err(CloudDiscoveryError::UnexpectedResponse);
    }
    for reservation in items(root, "reservationSet") {
        for instance in items(reservation, "instancesSet") {
            let id = at(instance, "instanceId").ok_or(CloudDiscoveryError::UnexpectedResponse)?;
            let mut row = CloudInstance::new(format!("aws:{region}:{id}"), id.to_owned());
            row.location = Some(region.to_owned());
            row.state = child(instance, "instanceState")
                .and_then(|n| at(n, "name"))
                .map(str::to_owned);
            row.instance_type = at(instance, "instanceType").map(str::to_owned);
            let platform = at(instance, "platform");
            let details = at(instance, "platformDetails").unwrap_or_default();
            row.os = if platform == Some("windows") || details.starts_with("Windows") {
                CloudGuestOs::Windows
            } else if details.starts_with("Red Hat")
                || details.starts_with("SUSE")
                || details.starts_with("Ubuntu")
            {
                CloudGuestOs::Linux
            } else {
                // "Linux/UNIX" is a billing category, not proof of a Linux guest.
                CloudGuestOs::Unknown
            };
            row.add_address(true, at(instance, "ipAddress"))?;
            row.add_address(false, at(instance, "privateIpAddress"))?;
            for nic in items(instance, "networkInterfaceSet") {
                for addr in items(nic, "privateIpAddressesSet") {
                    row.add_address(false, at(addr, "privateIpAddress"))?;
                    row.add_address(
                        true,
                        child(addr, "association").and_then(|n| at(n, "publicIp")),
                    )?;
                }
                for addr in items(nic, "ipv6AddressesSet") {
                    // EC2 subnets can now have private IPv6, so do not infer public routing.
                    CloudInstance::remember_address(
                        &mut row.unclassified_ips,
                        at(addr, "ipv6Address"),
                    )?;
                }
            }
            for tag in items(instance, "tagSet") {
                if let Some(key) = at(tag, "key") {
                    let value = at(tag, "value").unwrap_or_default();
                    if key == "Name" && !value.is_empty() {
                        row.name = value.to_owned();
                    }
                    row.tags.insert(key.to_owned(), value.to_owned());
                }
            }
            inventory.insert(row)?;
        }
    }
    let cursor = at(root, "nextToken");
    if cursor.is_some_and(|s| s.len() > 16_384 || s.chars().any(char::is_control)) {
        return Err(CloudDiscoveryError::InvalidPagination);
    }
    Ok(cursor.map(str::to_owned))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ec2_sigv4_signs_the_session_token_and_exact_form_bytes() {
        // Reference value calculated independently using SHA-256 and Python's HMAC.
        let context = SigningContext {
            host: "ec2.us-east-1.amazonaws.com",
            region: "us-east-1",
            key_id: "FIXTUREACCESSKEY",
            secret: "fixture-secret",
            token: Some("fixture-token"),
        };
        let stamp = "20260403T010203Z";
        let payload_hash = hex::encode(Sha256::digest(body("")));
        let authorization = sign(&context, stamp, &payload_hash);
        assert!(authorization.contains(
            "SignedHeaders=content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token,"
        ));
        assert!(authorization.ends_with(
            "Signature=b8e544c0be8623cb946b2fde27b105e0115a5b082fe0201fd6e712f703049e29"
        ));
        let no_token = SigningContext {
            token: None,
            ..context
        };
        assert!(!sign(&no_token, stamp, &payload_hash).contains("x-amz-security-token"));
    }

    #[test]
    fn aws_inventory_keeps_missing_addresses_and_decodes_namespaced_pages() {
        let input = br#"<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
            <reservationSet><item><instancesSet>
                <item><instanceId>i-1</instanceId><platform>windows</platform><tagSet><item><key>Name</key><value>Server</value></item></tagSet>
                <privateIpAddress>10.0.0.1</privateIpAddress><ipAddress>192.0.2.50</ipAddress>
                <networkInterfaceSet><item><privateIpAddressesSet><item><privateIpAddress>10.0.0.5</privateIpAddress><association><publicIp>192.0.2.51</publicIp></association></item></privateIpAddressesSet></item></networkInterfaceSet></item>
                <item><instanceId>i-2</instanceId></item>
            </instancesSet></item></reservationSet><nextToken>abc+/?=</nextToken></DescribeInstancesResponse>"#;
        let mut result = Inventory::default();
        assert_eq!(
            parse_page(input, "us-east-1", &mut result)
                .unwrap()
                .as_deref(),
            Some("abc+/?=")
        );
        let rows = result.finish();
        assert_eq!(rows[0].name, "Server");
        assert_eq!(rows[0].os, CloudGuestOs::Windows);
        assert_eq!(rows[0].private_ips.len(), 2);
        assert_eq!(rows[0].public_ips.len(), 2);
        assert!(rows[1].private_ips.is_empty() && rows[1].public_ips.is_empty());
        assert!(body("abc+/?=").ends_with("abc%2B%2F%3F%3D"));
        assert!(ec2_host("us-east-1.evil.example").is_err());
        assert_eq!(
            ec2_host("cn-north-1").unwrap(),
            "ec2.cn-north-1.amazonaws.com.cn"
        );
    }
}
