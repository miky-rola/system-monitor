use std::io::Write;
use std::process::{Command, Stdio};
use sysinfo::{System, SystemExt};
use crate::alerts::Alert;
use crate::config::WebhookFormat;

const TIMEOUT_SECS: &str = "10";
const JSON_CONTENT_TYPE: &str = "Content-Type: application/json";

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PayloadStyle {
    Generic,
    Slack,
    Discord,
    Ntfy,
}

#[derive(Debug, PartialEq)]
pub struct WebhookRequest {
    pub headers: Vec<String>,
    pub body: String,
}

pub fn validate_url(url: &str) -> Result<(), String> {
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("it must start with http:// or https://".to_string());
    }
    if url.chars().any(|character| character.is_control() || character.is_whitespace()) {
        return Err("it must not contain spaces or control characters".to_string());
    }
    if host_of(url).is_empty() {
        return Err("it has no host".to_string());
    }
    Ok(())
}

pub fn host_of(url: &str) -> &str {
    let after_scheme = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or_default();
    let host_and_port = authority.rsplit_once('@').map_or(authority, |(_, host)| host);

    if host_and_port.starts_with('[') {
        return host_and_port.split_inclusive(']').next().unwrap_or_default();
    }
    host_and_port.split(':').next().unwrap_or_default()
}

pub fn payload_style(format: WebhookFormat, url: &str) -> PayloadStyle {
    match format {
        WebhookFormat::Generic => PayloadStyle::Generic,
        WebhookFormat::Slack => PayloadStyle::Slack,
        WebhookFormat::Discord => PayloadStyle::Discord,
        WebhookFormat::Ntfy => PayloadStyle::Ntfy,
        WebhookFormat::Auto => {
            let host = host_of(url).to_lowercase();
            if host == "hooks.slack.com" {
                PayloadStyle::Slack
            } else if host == "discord.com" || host == "discordapp.com" || host.ends_with(".discord.com") {
                PayloadStyle::Discord
            } else if host == "ntfy.sh" {
                PayloadStyle::Ntfy
            } else {
                PayloadStyle::Generic
            }
        }
    }
}

pub fn build_request(alert: &Alert, host: &str, style: PayloadStyle) -> WebhookRequest {
    match style {
        PayloadStyle::Generic => WebhookRequest {
            headers: vec![JSON_CONTENT_TYPE.to_string()],
            body: serde_json::json!({
                "source": "system-monitor",
                "host": host,
                "kind": alert.source.slug(),
                "title": alert.title,
                "message": alert.body,
            })
            .to_string(),
        },
        PayloadStyle::Slack => WebhookRequest {
            headers: vec![JSON_CONTENT_TYPE.to_string()],
            body: serde_json::json!({
                "text": format!("*{}* on {host}\n{}", alert.title, alert.body),
            })
            .to_string(),
        },
        PayloadStyle::Discord => WebhookRequest {
            headers: vec![JSON_CONTENT_TYPE.to_string()],
            body: serde_json::json!({
                "content": format!("**{}** on {host}\n{}", alert.title, alert.body),
            })
            .to_string(),
        },
        PayloadStyle::Ntfy => WebhookRequest {
            headers: vec![format!("Title: {}", alert.title), "Tags: warning".to_string()],
            body: format!("{}\nHost: {host}", alert.body),
        },
    }
}

fn curl_quoted(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        match character {
            '\\' => quoted.push_str("\\\\"),
            '"' => quoted.push_str("\\\""),
            '\n' => quoted.push_str("\\n"),
            '\r' => quoted.push_str("\\r"),
            '\t' => quoted.push_str("\\t"),
            other => quoted.push(other),
        }
    }
    quoted.push('"');
    quoted
}

fn curl_config(url: &str, request: &WebhookRequest) -> String {
    let mut config = format!("url = {}\n", curl_quoted(url));
    for header in &request.headers {
        let single_line: String = header.chars().filter(|character| !character.is_control()).collect();
        config.push_str(&format!("header = {}\n", curl_quoted(&single_line)));
    }
    config.push_str(&format!("data-raw = {}\n", curl_quoted(&request.body)));
    config
}

pub fn send(url: &str, request: &WebhookRequest) -> Result<(), String> {
    let mut curl = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            TIMEOUT_SECS,
            "--proto",
            "=http,https",
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                "curl was not found on PATH; webhook alerts need curl".to_string()
            } else {
                error.to_string()
            }
        })?;

    curl.stdin
        .take()
        .expect("curl stdin is piped")
        .write_all(curl_config(url, request).as_bytes())
        .map_err(|error| error.to_string())?;

    let output = curl.wait_with_output().map_err(|error| error.to_string())?;
    if output.status.success() {
        return Ok(());
    }

    let stderr = String::from_utf8_lossy(&output.stderr);
    let message = stderr.trim();
    if message.is_empty() {
        Err(format!("curl exited with {}", output.status))
    } else {
        Err(message.to_string())
    }
}

pub fn post_alert(url: &str, format: WebhookFormat, alert: &Alert) -> Result<(), String> {
    let host = System::new().host_name().unwrap_or_default();
    send(url, &build_request(alert, &host, payload_style(format, url)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::AlertSource;
    use std::io::{BufRead, BufReader, Read};
    use std::net::TcpListener;

    fn cpu_alert() -> Alert {
        Alert {
            source: AlertSource::Cpu,
            title: "High CPU Usage".to_string(),
            body: "Average CPU at 95.0% (threshold: 90%)".to_string(),
        }
    }

    #[test]
    fn http_and_https_urls_are_valid() {
        assert_eq!(validate_url("https://hooks.slack.com/services/T/B/x"), Ok(()));
        assert_eq!(validate_url("http://127.0.0.1:8080/hook"), Ok(()));
    }

    #[test]
    fn other_schemes_are_rejected() {
        assert!(validate_url("file:///etc/passwd").is_err());
        assert!(validate_url("ftp://example.com/x").is_err());
        assert!(validate_url("example.com/hook").is_err());
    }

    #[test]
    fn urls_with_whitespace_or_control_characters_are_rejected() {
        assert!(validate_url("https://example.com/a b").is_err());
        assert!(validate_url("https://example.com/a\noutput = \"/tmp/x\"").is_err());
    }

    #[test]
    fn urls_without_a_host_are_rejected() {
        assert!(validate_url("https://").is_err());
        assert!(validate_url("https:///path").is_err());
    }

    #[test]
    fn the_host_is_extracted_without_credentials_port_or_path() {
        assert_eq!(host_of("https://hooks.slack.com/services/T/B/x"), "hooks.slack.com");
        assert_eq!(host_of("http://user:secret@example.com:8080/p?q=1"), "example.com");
        assert_eq!(host_of("https://ntfy.sh"), "ntfy.sh");
        assert_eq!(host_of("https://example.com?token=abc"), "example.com");
        assert_eq!(host_of("http://[::1]:8080/hook"), "[::1]");
    }

    #[test]
    fn auto_picks_the_style_from_known_hosts() {
        assert_eq!(
            [
                payload_style(WebhookFormat::Auto, "https://hooks.slack.com/services/T/B/x"),
                payload_style(WebhookFormat::Auto, "https://discord.com/api/webhooks/1/abc"),
                payload_style(WebhookFormat::Auto, "https://canary.discord.com/api/webhooks/1/abc"),
                payload_style(WebhookFormat::Auto, "https://discordapp.com/api/webhooks/1/abc"),
                payload_style(WebhookFormat::Auto, "https://ntfy.sh/my-topic"),
                payload_style(WebhookFormat::Auto, "https://example.com/hook"),
            ],
            [
                PayloadStyle::Slack,
                PayloadStyle::Discord,
                PayloadStyle::Discord,
                PayloadStyle::Discord,
                PayloadStyle::Ntfy,
                PayloadStyle::Generic,
            ]
        );
    }

    #[test]
    fn an_explicit_format_overrides_the_host() {
        assert_eq!(
            [
                payload_style(WebhookFormat::Ntfy, "https://ntfy.example.com/alerts"),
                payload_style(WebhookFormat::Generic, "https://hooks.slack.com/services/T/B/x"),
                payload_style(WebhookFormat::Slack, "https://example.com/hook"),
                payload_style(WebhookFormat::Discord, "https://example.com/hook"),
            ],
            [
                PayloadStyle::Ntfy,
                PayloadStyle::Generic,
                PayloadStyle::Slack,
                PayloadStyle::Discord,
            ]
        );
    }

    #[test]
    fn the_generic_payload_is_structured_json() {
        let request = build_request(&cpu_alert(), "studio", PayloadStyle::Generic);

        assert_eq!(request.headers, vec!["Content-Type: application/json".to_string()]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
            serde_json::json!({
                "source": "system-monitor",
                "host": "studio",
                "kind": "cpu",
                "title": "High CPU Usage",
                "message": "Average CPU at 95.0% (threshold: 90%)"
            })
        );
    }

    #[test]
    fn the_slack_payload_uses_a_text_field() {
        let request = build_request(&cpu_alert(), "studio", PayloadStyle::Slack);

        assert_eq!(request.headers, vec!["Content-Type: application/json".to_string()]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
            serde_json::json!({
                "text": "*High CPU Usage* on studio\nAverage CPU at 95.0% (threshold: 90%)"
            })
        );
    }

    #[test]
    fn the_discord_payload_uses_a_content_field() {
        let request = build_request(&cpu_alert(), "studio", PayloadStyle::Discord);

        assert_eq!(request.headers, vec!["Content-Type: application/json".to_string()]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&request.body).unwrap(),
            serde_json::json!({
                "content": "**High CPU Usage** on studio\nAverage CPU at 95.0% (threshold: 90%)"
            })
        );
    }

    #[test]
    fn the_ntfy_payload_is_plain_text_with_a_title_header() {
        assert_eq!(
            build_request(&cpu_alert(), "studio", PayloadStyle::Ntfy),
            WebhookRequest {
                headers: vec!["Title: High CPU Usage".to_string(), "Tags: warning".to_string()],
                body: "Average CPU at 95.0% (threshold: 90%)\nHost: studio".to_string(),
            }
        );
    }

    #[test]
    fn the_curl_config_escapes_quotes_backslashes_and_newlines() {
        let request = WebhookRequest {
            headers: vec!["Title: say \"hi\"\r\nX-Injected: 1".to_string()],
            body: "{\"text\":\"a\\nb\"}\nsecond line".to_string(),
        };

        assert_eq!(
            curl_config("https://example.com/hook", &request),
            "url = \"https://example.com/hook\"\n\
             header = \"Title: say \\\"hi\\\"X-Injected: 1\"\n\
             data-raw = \"{\\\"text\\\":\\\"a\\\\nb\\\"}\\nsecond line\"\n"
        );
    }

    fn serve_once(status_line: &'static str) -> (String, std::thread::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut head = String::new();
            let mut content_length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if let Some(value) = line.to_lowercase().strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap();
                }
                if line == "\r\n" {
                    break;
                }
                head.push_str(&line);
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();
            write!(stream, "{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            format!("{head}\r\n{}", String::from_utf8(body).unwrap())
        });

        (url, server)
    }

    #[test]
    fn send_posts_the_headers_and_body_through_curl() {
        let (url, server) = serve_once("HTTP/1.1 200 OK");
        let request = build_request(&cpu_alert(), "studio", PayloadStyle::Ntfy);

        assert_eq!(send(&url, &request), Ok(()));

        let received = server.join().unwrap();
        assert!(received.starts_with("POST /hook HTTP/1.1\r\n"), "{received}");
        assert!(received.contains("Title: High CPU Usage\r\n"), "{received}");
        assert!(received.contains("Tags: warning\r\n"), "{received}");
        assert!(
            received.ends_with("\r\n\r\nAverage CPU at 95.0% (threshold: 90%)\nHost: studio"),
            "{received}"
        );
    }

    #[test]
    fn send_reports_an_http_error() {
        let (url, server) = serve_once("HTTP/1.1 500 Internal Server Error");
        let request = build_request(&cpu_alert(), "studio", PayloadStyle::Generic);

        let outcome = send(&url, &request);
        server.join().unwrap();

        assert!(matches!(&outcome, Err(reason) if reason.contains("500")), "{outcome:?}");
    }
}
