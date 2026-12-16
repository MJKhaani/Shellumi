use super::*;

pub(super) async fn discover(
    client: &Client,
    token: &str,
) -> Result<Vec<CloudInstance>, CloudDiscoveryError> {
    let first = Url::parse("https://api.digitalocean.com/v2/droplets?per_page=100")
        .map_err(|_| CloudDiscoveryError::InvalidInput)?;
    list_droplets(client, token, first).await
}

async fn list_droplets(
    client: &Client,
    token: &str,
    first: Url,
) -> Result<Vec<CloudInstance>, CloudDiscoveryError> {
    let mut url = first.clone();
    let mut guard = PageGuard::default();
    let mut inventory = Inventory::default();
    loop {
        guard.visit(url.as_str())?;
        let data = fetch_json(bearer(client, url, token)?, &mut guard).await?;
        parse_page(&data, &mut inventory)?;
        match next_link(&data["links"]["pages"]["next"])? {
            Some(raw) => url = continuation(&first, raw)?,
            None => return Ok(inventory.finish()),
        }
    }
}

fn parse_page(data: &Value, inventory: &mut Inventory) -> Result<(), CloudDiscoveryError> {
    let droplets = data["droplets"]
        .as_array()
        .ok_or(CloudDiscoveryError::UnexpectedResponse)?;
    for droplet in droplets {
        let id = droplet["id"]
            .as_u64()
            .filter(|id| *id > 0)
            .ok_or(CloudDiscoveryError::UnexpectedResponse)?;
        let mut row = CloudInstance::new(
            format!("do:{id}"),
            required_str(droplet, "name")?.to_owned(),
        );
        row.location = string(&droplet["region"], "slug");
        row.state = string(droplet, "status");
        row.instance_type = string(droplet, "size_slug");
        if droplet["image"]["distribution"].as_str().is_some_and(|os| {
            [
                "ubuntu",
                "debian",
                "fedora",
                "rocky linux",
                "almalinux",
                "centos",
                "arch linux",
                "alpine linux",
                "opensuse",
                "rancheros",
            ]
            .iter()
            .any(|linux| os.eq_ignore_ascii_case(linux))
        }) {
            row.os = CloudGuestOs::Linux;
        }
        for family in ["v4", "v6"] {
            if let Some(networks) = droplet["networks"][family].as_array() {
                for network in networks {
                    match network["type"].as_str() {
                        Some("public") => row.add_address(true, network["ip_address"].as_str())?,
                        Some("private") => {
                            row.add_address(false, network["ip_address"].as_str())?
                        }
                        _ => (),
                    }
                }
            }
        }
        if let Some(tags) = droplet["tags"].as_array() {
            row.tags.extend(
                tags.iter()
                    .filter_map(|tag| tag.as_str().map(|tag| (tag.to_owned(), String::new()))),
            );
        }
        inventory.insert(row)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn droplet_client_reads_multiple_pages_with_same_origin_bearer() {
        use std::io::{BufRead, BufReader, Write};
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let base = Url::parse(&format!(
            "http://{}/v2/droplets?page=1",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let server = std::thread::spawn(move || {
            listener.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + Duration::from_secs(6);
            for page in [1, 2] {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        Err(e) => panic!("fixture did not receive page {page}: {e}"),
                    }
                };
                // Windows accepted sockets can inherit the listener's nonblocking
                // mode. Keep polling accept, but wait for request bytes on each stream.
                stream.set_nonblocking(false).unwrap();
                let timeout = Some(Duration::from_secs(3));
                stream.set_read_timeout(timeout).unwrap();
                stream.set_write_timeout(timeout).unwrap();
                let mut reader = BufReader::new(&stream);
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    let bytes = reader
                        .read_line(&mut line)
                        .unwrap_or_else(|error| panic!("reading page {page} headers: {error}"));
                    assert_ne!(bytes, 0, "page {page} closed before headers ended");
                    if line == "\r\n" {
                        break;
                    }
                    request.push_str(&line);
                }
                assert!(request.starts_with(&format!("GET /v2/droplets?page={page} HTTP/1.1")));
                assert!(request
                    .to_ascii_lowercase()
                    .contains("authorization: bearer fixture-token\r\n"));
                let next = if page == 1 {
                    serde_json::json!({"pages": {"next": "?page=2"}})
                } else {
                    serde_json::Value::Null
                };
                let body = serde_json::json!({"droplets": [{"id": page, "name": format!("droplet-{page}")}], "links": next}).to_string();
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        // The production entry point requires HTTPS. Only this fixture supplies a loopback URL.
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap();
        let rows = list_droplets(&client, "fixture-token", base).await.unwrap();
        server.join().unwrap();
        assert_eq!(
            rows.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["do:1", "do:2"]
        );
    }

    #[test]
    fn droplet_inventory_reports_both_families_without_inventing_a_hostname() {
        let mut result = Inventory::default();
        parse_page(
            &serde_json::json!({"droplets": [
            {"id": 1, "name": "ubuntu", "image": {"distribution": "Ubuntu"}, "networks": {
                "v4":[{"type":"private","ip_address":"10.0.0.3"}],
                "v6":[{"type":"public","ip_address":"2001:db8::1"}]}},
            {"id": 2, "name":"offline"}]}),
            &mut result,
        )
        .unwrap();
        let rows = result.finish();
        assert_eq!(rows[0].os, CloudGuestOs::Linux);
        assert_eq!(
            rows[0].public_ips,
            vec!["2001:db8::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            rows[0].private_ips,
            vec!["10.0.0.3".parse::<IpAddr>().unwrap()]
        );
        assert!(rows[1].private_ips.is_empty() && rows[1].public_ips.is_empty());
    }
}
