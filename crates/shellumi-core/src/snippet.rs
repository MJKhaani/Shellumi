//! Snippet and command automation engine.
//!
//! Provides UI-independent abstractions for:
//! - Reusable scripts and command templates (`Snippet`)
//! - Template variable extraction (`{{var}}`, `{{var:-default}}`)
//! - Safe variable interpolation and parameter substitution
//! - Secret redaction in command previews
//! - POSIX shell quoting and argument escaping
//! - Library serialization and deserialization (JSON format)

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SnippetError {
    InvalidName,
    InvalidCommand,
    InvalidVariableName(String),
    MissingVariable(String),
    Serialization(String),
    Deserialization(String),
}

impl fmt::Display for SnippetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => {
                f.write_str("snippet name cannot be empty or contain control characters")
            }
            Self::InvalidCommand => f.write_str("snippet command cannot be empty"),
            Self::InvalidVariableName(name) => write!(
                f,
                "invalid variable name '{name}': must be alphanumeric or underscore"
            ),
            Self::MissingVariable(name) => write!(f, "missing required snippet variable: '{name}'"),
            Self::Serialization(err) => write!(f, "snippet serialization error: {err}"),
            Self::Deserialization(err) => write!(f, "snippet deserialization error: {err}"),
        }
    }
}

impl std::error::Error for SnippetError {}

/// A declared variable within a snippet template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnippetVariable {
    pub name: String,
    pub default_value: Option<String>,
    pub description: Option<String>,
    pub is_secret: bool,
}

impl SnippetVariable {
    pub fn new(name: impl Into<String>) -> Result<Self, SnippetError> {
        let name = name.into();
        validate_var_name(&name)?;
        Ok(Self {
            name,
            default_value: None,
            description: None,
            is_secret: false,
        })
    }

    pub fn with_default(mut self, default: impl Into<String>) -> Self {
        self.default_value = Some(default.into());
        self
    }

    pub fn with_description(mut self, description: impl Into<String>) -> Self {
        self.description = Some(description.into());
        self
    }

    pub fn secret(mut self, is_secret: bool) -> Self {
        self.is_secret = is_secret;
        self
    }
}

/// A reusable snippet / command template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub name: String,
    pub command: String,
    pub description: Option<String>,
    pub tags: Vec<String>,
    pub variables: Vec<SnippetVariable>,
}

impl Snippet {
    pub fn new(
        name: impl Into<String>,
        command: impl Into<String>,
        description: Option<String>,
        tags: &[String],
    ) -> Result<Self, SnippetError> {
        let name = name.into();
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.chars().any(char::is_control) {
            return Err(SnippetError::InvalidName);
        }
        let command = command.into();
        let trimmed_command = command.trim();
        if trimmed_command.is_empty() {
            return Err(SnippetError::InvalidCommand);
        }

        let clean_tags: Vec<String> = tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();

        let extracted_vars = extract_variables(&command)?;

        Ok(Self {
            name: trimmed_name.to_string(),
            command,
            description: description.map(|d| d.trim().to_string()),
            tags: clean_tags,
            variables: extracted_vars,
        })
    }

    /// Renders the executable command with the given parameter map.
    pub fn render(&self, params: &HashMap<String, String>) -> Result<String, SnippetError> {
        render_command(&self.command, params)
    }

    /// Renders a preview of the command with secret variables redacted (`[REDACTED]`).
    pub fn render_preview(&self, params: &HashMap<String, String>) -> Result<String, SnippetError> {
        render_preview(&self.command, params, &self.variables)
    }
}

fn validate_var_name(name: &str) -> Result<(), SnippetError> {
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return Err(SnippetError::InvalidVariableName(name.to_string()));
    }
    Ok(())
}

/// Scans a command template and extracts declared `{{var}}` or `{{var:-default}}` tokens.
pub fn extract_variables(command: &str) -> Result<Vec<SnippetVariable>, SnippetError> {
    let mut vars = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut rest = command;
    while let Some(start_idx) = rest.find("{{") {
        let after_start = &rest[start_idx + 2..];
        if let Some(end_idx) = after_start.find("}}") {
            let token = after_start[..end_idx].trim();
            if !token.is_empty() {
                let (name, default_val) = match token.find(":-") {
                    Some(split_idx) => {
                        let n = token[..split_idx].trim();
                        let d = token[split_idx + 2..].trim();
                        (n, Some(d.to_string()))
                    }
                    None => (token, None),
                };

                validate_var_name(name)?;

                if seen.insert(name.to_string()) {
                    let is_secret = name.to_lowercase().contains("pass")
                        || name.to_lowercase().contains("secret")
                        || name.to_lowercase().contains("token")
                        || name.to_lowercase().contains("key");

                    vars.push(SnippetVariable {
                        name: name.to_string(),
                        default_value: default_val,
                        description: None,
                        is_secret,
                    });
                }
            }
            rest = &after_start[end_idx + 2..];
        } else {
            break;
        }
    }

    Ok(vars)
}

/// Replaces `{{var}}` tokens in a command string with supplied parameters or defaults.
pub fn render_command(
    command: &str,
    params: &HashMap<String, String>,
) -> Result<String, SnippetError> {
    let mut result = String::with_capacity(command.len());
    let mut rest = command;

    while let Some(start_idx) = rest.find("{{") {
        result.push_str(&rest[..start_idx]);
        let after_start = &rest[start_idx + 2..];
        if let Some(end_idx) = after_start.find("}}") {
            let token = after_start[..end_idx].trim();
            let (name, default_val) = match token.find(":-") {
                Some(split_idx) => {
                    let n = token[..split_idx].trim();
                    let d = token[split_idx + 2..].trim();
                    (n, Some(d))
                }
                None => (token, None),
            };

            if let Some(val) = params.get(name) {
                result.push_str(val);
            } else if let Some(def) = default_val {
                result.push_str(def);
            } else {
                return Err(SnippetError::MissingVariable(name.to_string()));
            }

            rest = &after_start[end_idx + 2..];
        } else {
            result.push_str("{{");
            rest = after_start;
        }
    }

    result.push_str(rest);
    Ok(result)
}

/// Renders a preview with any secret variable replaced by `[REDACTED]`.
pub fn render_preview(
    command: &str,
    params: &HashMap<String, String>,
    variables: &[SnippetVariable],
) -> Result<String, SnippetError> {
    let secret_names: std::collections::HashSet<&str> = variables
        .iter()
        .filter(|v| v.is_secret)
        .map(|v| v.name.as_str())
        .collect();

    let mut preview_params = params.clone();
    for v in variables {
        if secret_names.contains(v.name.as_str()) {
            preview_params.insert(v.name.clone(), "[REDACTED]".to_string());
        }
    }

    render_command(command, &preview_params)
}

/// Quotes a string safely for POSIX shell execution (`'string'` with single quotes escaped).
pub fn shell_escape(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' || c == '/')
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Serializes a slice of snippets to formatted JSON.
pub fn export_snippets_json(snippets: &[Snippet]) -> Result<String, SnippetError> {
    serde_json::to_string_pretty(snippets).map_err(|e| SnippetError::Serialization(e.to_string()))
}

/// Deserializes a slice of snippets from JSON.
pub fn parse_snippets_json(json_str: &str) -> Result<Vec<Snippet>, SnippetError> {
    serde_json::from_str(json_str).map_err(|e| SnippetError::Deserialization(e.to_string()))
}

const SNIPPET_METADATA_PREFIX: &str = "__shellumi_";
const SNIPPET_PACKAGE_PREFIX: &str = "__shellumi_package_v1:";
const PACKAGE_FILE_LIMIT: usize = 4 * 1024 * 1024;
const PACKAGE_SNIPPET_LIMIT: usize = 512;

fn package_name(name: &str) -> Result<&str, SnippetError> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(SnippetError::InvalidName);
    }
    Ok(name)
}

pub fn snippet_package_name(tags: &[String]) -> Option<String> {
    tags.iter().find_map(|tag| {
        let suffix = tag.strip_prefix(SNIPPET_PACKAGE_PREFIX)?;
        if suffix.len() > 256 {
            return None;
        }
        let name = String::from_utf8(hex::decode(suffix).ok()?).ok()?;
        Some(package_name(&name).ok()?.to_owned())
    })
}

pub fn visible_snippet_tags(tags: &[String]) -> Vec<String> {
    tags.iter()
        .filter(|tag| !tag.starts_with(SNIPPET_METADATA_PREFIX))
        .cloned()
        .collect()
}

pub fn assign_snippet_package(
    tags: &mut Vec<String>,
    name: Option<&str>,
) -> Result<(), SnippetError> {
    let name = name.map(package_name).transpose()?;
    tags.retain(|tag| !tag.starts_with(SNIPPET_PACKAGE_PREFIX));
    if let Some(name) = name {
        tags.push(format!("{SNIPPET_PACKAGE_PREFIX}{}", hex::encode(name)));
    }
    Ok(())
}

/// OS or network-device CLI family that a package supports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetPlatform {
    #[default]
    Any,
    Linux,
    MacOs,
    Windows,
    CiscoIos,
    CiscoIosXe,
    CiscoNxOs,
}

/// Shell or CLI dialect that a package supports, independently of its OS.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnippetShell {
    #[default]
    Any,
    Bash,
    Zsh,
    Fish,
    PowerShell,
    Cmd,
    CiscoCli,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SnippetTerminalContext {
    pub platform: Option<SnippetPlatform>,
    pub shell: Option<SnippetShell>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnippetCompatibility {
    pub platform: SnippetPlatform,
    pub shell: SnippetShell,
}

impl SnippetCompatibility {
    /// Unknown session values match only unrestricted package dimensions.
    pub fn matches(&self, context: SnippetTerminalContext) -> bool {
        (self.platform == SnippetPlatform::Any || context.platform == Some(self.platform))
            && (self.shell == SnippetShell::Any || context.shell == Some(self.shell))
    }
}

/// Vault-owned package metadata; names are vault-local keys for package membership.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnippetPackageRecord {
    pub name: String,
    pub compatibility: SnippetCompatibility,
}

impl SnippetPackageRecord {
    pub fn validated_name(&self) -> Result<&str, SnippetError> {
        package_name(&self.name)
    }
}

/// A portable package does not contain vault references or execution targets.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnippetPackage {
    version: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<SnippetCompatibility>,
    pub snippets: Vec<Snippet>,
}

fn validated_package(mut package: SnippetPackage) -> Result<SnippetPackage, SnippetError> {
    if !matches!(
        (package.version, package.compatibility),
        (1, None) | (2, Some(_))
    ) {
        return Err(SnippetError::Deserialization(
            "unsupported snippet package version".into(),
        ));
    }
    package.name = package_name(&package.name)?.to_owned();
    if (package.version == 1 && package.snippets.is_empty())
        || package.snippets.len() > PACKAGE_SNIPPET_LIMIT
    {
        return Err(SnippetError::Deserialization(
            "snippet package has an invalid number of snippets (maximum 512)".into(),
        ));
    }
    let mut names = std::collections::HashSet::new();
    for original in &mut package.snippets {
        if original.command.len() > 64 * 1024
            || original.name.len() > 256
            || original
                .command
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            || original.tags.len() > 64
            || original.tags.iter().any(|tag| {
                tag.len() > 256 || tag.contains(',') || tag.chars().any(char::is_control)
            })
        {
            return Err(SnippetError::Deserialization(
                "snippet exceeds package field limits".into(),
            ));
        }
        let mut validated = Snippet::new(
            &original.name,
            &original.command,
            original.description.clone(),
            &visible_snippet_tags(&original.tags),
        )
        .map_err(|_| SnippetError::Deserialization("invalid snippet template in package".into()))?;
        if !names.insert(validated.name.to_lowercase()) {
            return Err(SnippetError::Deserialization(
                "duplicate snippet name in package".into(),
            ));
        }
        if original.variables.len() > 128 || validated.variables.len() > 128 {
            return Err(SnippetError::Deserialization(
                "too many snippet variables".into(),
            ));
        }
        for variable in &mut validated.variables {
            if let Some(saved) = original
                .variables
                .iter()
                .find(|item| item.name == variable.name)
            {
                variable.is_secret |= saved.is_secret;
                variable.description.clone_from(&saved.description);
            }
            if variable.is_secret {
                // A default embedded in the shell template would still leak
                // via command, so refuse to serialize/import that package.
                if original
                    .command
                    .split("{{")
                    .skip(1)
                    .filter_map(|token| token.split_once("}}"))
                    .any(|(token, _)| {
                        token
                            .split_once(":-")
                            .is_some_and(|(name, _)| name.trim() == variable.name)
                    })
                {
                    return Err(SnippetError::Serialization(
                        "remove inline secret defaults before sharing a snippet package".into(),
                    ));
                }
                variable.default_value = None;
            }
        }
        *original = validated;
    }
    Ok(package)
}

pub fn export_snippet_package(name: &str, snippets: &[Snippet]) -> Result<String, SnippetError> {
    serialize_package(SnippetPackage {
        version: 1,
        name: name.to_owned(),
        compatibility: None,
        snippets: snippets.to_vec(),
    })
}

pub fn export_typed_snippet_package(
    package: &SnippetPackageRecord,
    snippets: &[Snippet],
) -> Result<String, SnippetError> {
    serialize_package(SnippetPackage {
        version: 2,
        name: package.name.clone(),
        compatibility: Some(package.compatibility),
        snippets: snippets.to_vec(),
    })
}

fn serialize_package(package: SnippetPackage) -> Result<String, SnippetError> {
    let package = validated_package(package)?;
    let json = serde_json::to_string_pretty(&package)
        .map_err(|_| SnippetError::Serialization("unable to serialize package".into()))?;
    if json.len() > PACKAGE_FILE_LIMIT {
        return Err(SnippetError::Serialization(
            "snippet package exceeds 4 MiB".into(),
        ));
    }
    Ok(json)
}

pub fn parse_snippet_package(json: &str) -> Result<SnippetPackage, SnippetError> {
    if json.len() > PACKAGE_FILE_LIMIT {
        return Err(SnippetError::Deserialization(
            "snippet package exceeds 4 MiB".into(),
        ));
    }
    let package = serde_json::from_str(json)
        .map_err(|_| SnippetError::Deserialization("invalid snippet package JSON".into()))?;
    validated_package(package)
}

/// Validate both supported transfer formats and attach only local package metadata.
pub fn parse_snippet_transfer(json: &str) -> Result<Vec<Snippet>, SnippetError> {
    if json.len() > PACKAGE_FILE_LIMIT {
        return Err(SnippetError::Deserialization(
            "snippet package exceeds 4 MiB".into(),
        ));
    }
    if json.trim_start().starts_with('[') {
        let snippets = parse_snippets_json(json)
            .map_err(|_| SnippetError::Deserialization("invalid legacy snippet JSON".into()))?;
        if snippets.is_empty() {
            return Ok(snippets);
        }
        return Ok(validated_package(SnippetPackage {
            version: 1,
            name: "Legacy import".into(),
            compatibility: None,
            snippets,
        })?
        .snippets);
    }
    let mut package = parse_snippet_package(json)?;
    for snippet in &mut package.snippets {
        assign_snippet_package(&mut snippet.tags, Some(&package.name))?;
    }
    Ok(package.snippets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compatibility_uses_both_dimensions_and_does_not_guess() {
        use SnippetPlatform::{CiscoIos, CiscoNxOs, Linux};
        use SnippetShell::{Bash, CiscoCli, Zsh};
        let linux_zsh = SnippetTerminalContext {
            platform: Some(Linux),
            shell: Some(Zsh),
        };
        assert!(SnippetCompatibility {
            platform: Linux,
            ..Default::default()
        }
        .matches(linux_zsh));
        assert!(SnippetCompatibility {
            shell: Zsh,
            ..Default::default()
        }
        .matches(linux_zsh));
        assert!(!SnippetCompatibility {
            shell: Bash,
            ..Default::default()
        }
        .matches(linux_zsh));
        assert!(SnippetCompatibility::default().matches(SnippetTerminalContext::default()));
        let ios = SnippetCompatibility {
            platform: CiscoIos,
            shell: CiscoCli,
        };
        assert!(!ios.matches(SnippetTerminalContext::default()));
        assert!(!ios.matches(SnippetTerminalContext {
            platform: Some(CiscoNxOs),
            shell: Some(CiscoCli)
        }));
        assert!(ios.matches(SnippetTerminalContext {
            platform: Some(CiscoIos),
            shell: Some(CiscoCli)
        }));
    }

    #[test]
    fn portable_package_strips_targets_and_secret_defaults() {
        let mut snippet = Snippet::new("List", "printf {{token}}", None, &["safe".into()]).unwrap();
        assign_snippet_package(&mut snippet.tags, Some("Réseau, Fleet")).unwrap();
        snippet.tags.push("__shellumi_target_v1:private".into());
        snippet.variables[0].default_value = Some("private-secret".into());
        let json = export_snippet_package("Réseau, Fleet", &[snippet]).unwrap();
        assert!(!json.contains("private"));
        let imported = parse_snippet_transfer(&json).unwrap();
        assert_eq!(
            snippet_package_name(&imported[0].tags).as_deref(),
            Some("Réseau, Fleet")
        );
        assert_eq!(visible_snippet_tags(&imported[0].tags), ["safe"]);
        assert_eq!(imported[0].variables[0].default_value, None);
        let unsafe_template =
            Snippet::new("Unsafe", "printf {{token:-do_not_share}}", None, &[]).unwrap();
        assert!(export_snippet_package("Fleet", &[unsafe_template]).is_err());
    }

    #[test]
    fn validates_snippet_creation_and_rejections() {
        assert!(matches!(
            Snippet::new("", "echo hi", None, &[]),
            Err(SnippetError::InvalidName)
        ));
        assert!(matches!(
            Snippet::new("bad\nname", "echo hi", None, &[]),
            Err(SnippetError::InvalidName)
        ));
        assert!(matches!(
            Snippet::new("Valid", "   ", None, &[]),
            Err(SnippetError::InvalidCommand)
        ));

        let s = Snippet::new(
            "Restart Nginx",
            "sudo systemctl restart nginx",
            Some("Restarts the web server".into()),
            &["web".into(), "prod".into()],
        )
        .unwrap();
        assert_eq!(s.name, "Restart Nginx");
        assert_eq!(s.tags, vec!["web", "prod"]);
        assert!(s.variables.is_empty());
    }

    #[test]
    fn extracts_variables_and_detects_secrets() {
        let cmd = "docker run -d --name {{app_name}} -e DB_PASS={{db_password}} -p {{port:-8080}}:80 {{image}}";
        let vars = extract_variables(cmd).unwrap();
        assert_eq!(vars.len(), 4);

        assert_eq!(vars[0].name, "app_name");
        assert_eq!(vars[0].default_value, None);
        assert!(!vars[0].is_secret);

        assert_eq!(vars[1].name, "db_password");
        assert_eq!(vars[1].default_value, None);
        assert!(vars[1].is_secret); // detected via "password"

        assert_eq!(vars[2].name, "port");
        assert_eq!(vars[2].default_value.as_deref(), Some("8080"));
        assert!(!vars[2].is_secret);

        assert_eq!(vars[3].name, "image");
        assert_eq!(vars[3].default_value, None);
    }

    #[test]
    fn renders_command_with_parameters_and_defaults() {
        let cmd = "curl -u {{user}}:{{token}} https://{{host:-api.example.com}}/v1/{{endpoint}}";
        let mut params = HashMap::new();
        params.insert("user".to_string(), "admin".to_string());
        params.insert("token".to_string(), "supersecret123".to_string());
        params.insert("endpoint".to_string(), "status".to_string());

        // Uses default host
        let rendered = render_command(cmd, &params).unwrap();
        assert_eq!(
            rendered,
            "curl -u admin:supersecret123 https://api.example.com/v1/status"
        );

        // Overrides default host
        params.insert("host".to_string(), "custom.internal".to_string());
        let rendered2 = render_command(cmd, &params).unwrap();
        assert_eq!(
            rendered2,
            "curl -u admin:supersecret123 https://custom.internal/v1/status"
        );

        // Fails when required variable is missing
        params.remove("token");
        assert!(matches!(
            render_command(cmd, &params),
            Err(SnippetError::MissingVariable(v)) if v == "token"
        ));
    }

    #[test]
    fn redacts_secrets_in_preview() {
        let snippet = Snippet::new(
            "Deploy App",
            "deploy.sh --key {{api_key}} --env {{environment:-production}}",
            None,
            &[],
        )
        .unwrap();

        let mut params = HashMap::new();
        params.insert("api_key".to_string(), "sk_live_99887766".to_string());

        let preview = snippet.render_preview(&params).unwrap();
        assert_eq!(preview, "deploy.sh --key [REDACTED] --env production");

        let executable = snippet.render(&params).unwrap();
        assert_eq!(
            executable,
            "deploy.sh --key sk_live_99887766 --env production"
        );
    }

    #[test]
    fn escapes_posix_shell_arguments_safely() {
        assert_eq!(shell_escape(""), "''");
        assert_eq!(
            shell_escape("simple-name_123.tar.gz"),
            "simple-name_123.tar.gz"
        );
        assert_eq!(shell_escape("Hello World!"), "'Hello World!'");
        assert_eq!(
            shell_escape("user's password; rm -rf /"),
            "'user'\\''s password; rm -rf /'"
        );
    }

    #[test]
    fn json_export_and_import_roundtrip() {
        let snippets = vec![
            Snippet::new(
                "Health Check",
                "curl -f http://localhost:{{port:-3000}}/health",
                Some("Checks service health".into()),
                &["monitoring".into()],
            )
            .unwrap(),
            Snippet::new(
                "Backup Database",
                "pg_dump -U {{db_user}} {{db_name}} > {{backup_file}}",
                None,
                &["database".into(), "backup".into()],
            )
            .unwrap(),
        ];

        let json = export_snippets_json(&snippets).unwrap();
        let parsed = parse_snippets_json(&json).unwrap();
        assert_eq!(parsed, snippets);
    }
}
