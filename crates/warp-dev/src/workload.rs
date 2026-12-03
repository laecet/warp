//! Turning a workload into its development form and back, on the JSON
//! Kubernetes holds. The original replicas and pod template go into an
//! annotation, so any machine can restore them.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::manifest::Dev;
use crate::{NAME_ANNOTATION, ORIGINAL_ANNOTATION, SYNC_KEY_ENV, TOOLS_DIR, TOOLS_NAME, USER_CA_ENV};

/// What `down` puts back.
#[derive(Debug, Serialize, Deserialize)]
pub struct Original {
    pub replicas: Option<i64>,
    pub template: Value,
}

/// The saved original, when the workload is in development form.
pub fn original(workload: &Value) -> Result<Option<Original>> {
    match workload["metadata"]["annotations"][ORIGINAL_ANNOTATION].as_str() {
        Some(text) => Ok(Some(serde_json::from_str(text).context("the dev.warp/original annotation is not valid")?)),
        None => Ok(None),
    }
}

/// `k=v,k=v` for listing the workload's pods.
pub fn selector(workload: &Value) -> Result<String> {
    let labels = workload["spec"]["selector"]["matchLabels"].as_object().context("workload has no matchLabels")?;
    Ok(labels.iter().map(|(k, v)| format!("{k}={}", v.as_str().unwrap_or_default())).collect::<Vec<_>>().join(","))
}

/// Rewrites `workload` in place for development; `false` when it already
/// was, in which case nothing changes. `user_ca` is the SSH user CA the
/// container's server will trust and `sync_key` syncthing's API key.
pub fn to_dev(workload: &mut Value, dev: &Dev, user_ca: &str, sync_key: &str) -> Result<Change> {
    let (saved, change) = if let Some(saved) = original(workload)? {
        if pod_env(&workload["spec"]["template"], USER_CA_ENV).as_deref() == Some(user_ca) {
            return Ok(Change::Unchanged);
        }
        (saved, Change::Rolled)
    } else {
        let saved = Original {
            replicas: workload["spec"]["replicas"].as_i64(),
            template: workload["spec"]["template"].clone(),
        };
        (saved, Change::Switched)
    };
    // A pod being re-rolled keeps its sync key, so a paired local
    // syncthing still gets in.
    let sync_key = pod_env(&workload["spec"]["template"], SYNC_KEY_ENV).unwrap_or_else(|| sync_key.to_owned());
    let mut template = saved.template.clone();
    dev_template(&mut template, dev, user_ca, &sync_key)?;
    workload["metadata"]["annotations"][ORIGINAL_ANNOTATION] = json!(serde_json::to_string(&saved)?);
    workload["spec"]["replicas"] = json!(1);
    workload["spec"]["template"] = template;
    Ok(change)
}

/// What [`to_dev`] did to the workload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Already in development mode with this CA; the pod stays.
    Unchanged,
    /// Was serving normally; now one dev pod.
    Switched,
    /// Was in development mode for another CA (or manifest); the template
    /// was rendered again from the original, so the pod rolls.
    Rolled,
}

/// Puts the saved original back; `false` when there is none.
pub fn to_original(workload: &mut Value) -> Result<bool> {
    let Some(saved) = original(workload)? else { return Ok(false) };
    workload["spec"]["replicas"] = saved.replicas.map_or(Value::Null, |r| json!(r));
    workload["spec"]["template"] = saved.template;
    if let Some(annotations) = workload["metadata"]["annotations"].as_object_mut() {
        annotations.remove(ORIGINAL_ANNOTATION);
    }
    Ok(true)
}

fn dev_template(template: &mut Value, dev: &Dev, user_ca: &str, sync_key: &str) -> Result<()> {
    template["metadata"]["annotations"][NAME_ANNOTATION] = json!(dev.name);
    let spec = &mut template["spec"];
    let containers = spec["containers"].as_array_mut().context("pod template has no containers")?;
    let index = match &dev.container {
        Some(name) => containers
            .iter()
            .position(|c| c["name"] == *name)
            .with_context(|| format!("the pod template has no container {name:?}"))?,
        None => 0,
    };
    let container = containers.get_mut(index).context("pod template has no containers")?;
    if let Some(image) = &dev.image {
        container["image"] = json!(image);
    }
    container["command"] = json!([format!("{TOOLS_DIR}/bin/warp-dev-remote")]);
    container["args"] = json!([]);
    if let Some(object) = container.as_object_mut() {
        for key in ["livenessProbe", "readinessProbe", "startupProbe", "lifecycle"] {
            object.remove(key);
        }
    }
    if let Some(workdir) = &dev.workdir {
        container["workingDir"] = json!(workdir);
    }
    let env = array(&mut container["env"]);
    env.retain(|e| {
        e["name"].as_str().is_none_or(|n| n != USER_CA_ENV && n != SYNC_KEY_ENV && !dev.environment.contains_key(n))
    });
    env.push(json!({ "name": USER_CA_ENV, "value": user_ca }));
    env.push(json!({ "name": SYNC_KEY_ENV, "value": sync_key }));
    for (name, value) in &dev.environment {
        env.push(json!({ "name": name, "value": value }));
    }
    let mounts = array(&mut container["volumeMounts"]);
    mounts.retain(|m| m["name"] != TOOLS_NAME);
    mounts.push(json!({ "name": TOOLS_NAME, "mountPath": TOOLS_DIR }));

    let init = array(&mut spec["initContainers"]);
    init.retain(|c| c["name"] != TOOLS_NAME);
    init.insert(
        0,
        json!({
            "name": TOOLS_NAME,
            "image": dev.tools_image,
            "command": ["sh", "-c", format!("mkdir -p {TOOLS_DIR}/bin && cp /usr/local/bin/warp-dev-remote /usr/local/bin/syncthing {TOOLS_DIR}/bin/")],
            "volumeMounts": [{ "name": TOOLS_NAME, "mountPath": TOOLS_DIR }],
        }),
    );
    let volumes = array(&mut spec["volumes"]);
    volumes.retain(|v| v["name"] != TOOLS_NAME);
    volumes.push(json!({ "name": TOOLS_NAME, "emptyDir": {} }));
    Ok(())
}

/// The array at `value`, created when missing.
fn array(value: &mut Value) -> &mut Vec<Value> {
    if !value.is_array() {
        *value = Value::Array(Vec::new());
    }
    value.as_array_mut().expect("just made an array")
}

/// The value of `name` in the containers' environment of `pod`, a pod or
/// a pod template.
pub fn pod_env(pod: &Value, name: &str) -> Option<String> {
    pod["spec"]["containers"]
        .as_array()?
        .iter()
        .filter_map(|c| c["env"].as_array())
        .flatten()
        .find(|e| e["name"] == name)
        .and_then(|e| e["value"].as_str().map(str::to_owned))
}

/// Fails loudly on a workload that is not a Deployment or `StatefulSet`.
pub fn check_kind(workload: &Value) -> Result<()> {
    match workload["kind"].as_str() {
        Some("Deployment" | "StatefulSet") => Ok(()),
        other => bail!("unexpected workload kind {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev() -> Dev {
        Dev {
            name: "api".into(),
            context: None,
            namespace: "default".into(),
            kind: crate::WorkloadKind::Deployment,
            workload: "api".into(),
            container: Some("app".into()),
            image: Some("dev:latest".into()),
            command: vec![],
            workdir: Some("/app".into()),
            sync: vec![],
            ignore: vec![],
            forward: vec![],
            reverse: vec![],
            environment: [("DEBUG".to_owned(), "1".to_owned())].into(),
            login: None,
            tools_image: "warp:test".into(),
        }
    }

    fn deployment() -> Value {
        json!({
            "kind": "Deployment",
            "metadata": { "name": "api", "annotations": { "keep": "me" } },
            "spec": {
                "replicas": 3,
                "selector": { "matchLabels": { "app": "api" } },
                "template": {
                    "metadata": { "labels": { "app": "api" } },
                    "spec": {
                        "containers": [
                            { "name": "sidecar", "image": "envoy" },
                            { "name": "app", "image": "api:1", "readinessProbe": { "httpGet": { "path": "/" } },
                              "env": [ { "name": "DEBUG", "value": "0" }, { "name": "PORT", "value": "80" } ] }
                        ]
                    }
                }
            }
        })
    }

    #[test]
    fn round_trip() {
        let mut workload = deployment();
        let before = workload.clone();
        assert_eq!(to_dev(&mut workload, &dev(), "ssh-ed25519 AAAA", "key").unwrap(), Change::Switched);
        assert_eq!(
            to_dev(&mut workload, &dev(), "ssh-ed25519 AAAA", "other").unwrap(),
            Change::Unchanged,
            "a second up with the same CA keeps the pod"
        );
        let mut other_ca = workload.clone();
        assert_eq!(to_dev(&mut other_ca, &dev(), "ssh-ed25519 BBBB", "other").unwrap(), Change::Rolled);
        assert_eq!(pod_env(&other_ca["spec"]["template"], USER_CA_ENV).as_deref(), Some("ssh-ed25519 BBBB"));
        assert_eq!(pod_env(&other_ca["spec"]["template"], SYNC_KEY_ENV).as_deref(), Some("key"), "the sync key stays");
        assert_eq!(original(&other_ca).unwrap().unwrap().replicas, Some(3), "the original is still the original");
        assert_eq!(other_ca["spec"]["template"]["spec"]["initContainers"].as_array().unwrap().len(), 1);

        assert_eq!(workload["spec"]["replicas"], 1);
        assert_eq!(selector(&workload).unwrap(), "app=api");
        let template = &workload["spec"]["template"];
        assert_eq!(template["metadata"]["annotations"][NAME_ANNOTATION], "api");
        let app = &template["spec"]["containers"][1];
        assert_eq!(app["image"], "dev:latest");
        assert_eq!(app["command"][0], "/warp-dev/bin/warp-dev-remote");
        assert_eq!(app["workingDir"], "/app");
        assert!(app.get("readinessProbe").is_none());
        let env: Vec<&str> = app["env"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
        assert_eq!(env, ["PORT", USER_CA_ENV, SYNC_KEY_ENV, "DEBUG"], "ours replace the container's of the same name");
        assert_eq!(template["spec"]["initContainers"][0]["image"], "warp:test");
        assert_eq!(template["spec"]["volumes"][0]["name"], TOOLS_NAME);
        assert_eq!(template["spec"]["containers"][0]["image"], "envoy", "other containers are untouched");
        assert_eq!(pod_env(&json!({ "spec": template["spec"] }), SYNC_KEY_ENV).as_deref(), Some("key"));

        assert!(to_original(&mut workload).unwrap());
        assert!(!to_original(&mut workload).unwrap());
        assert_eq!(workload, before);
    }

    #[test]
    fn missing_pieces_are_errors() {
        let mut no_containers = json!({ "spec": { "template": { "spec": {} } } });
        assert!(to_dev(&mut no_containers, &dev(), "", "").is_err());
        let mut wrong_name = deployment();
        let mut dev = dev();
        dev.container = Some("web".into());
        assert!(to_dev(&mut wrong_name, &dev, "", "").unwrap_err().to_string().contains("web"));
        assert!(check_kind(&json!({ "kind": "Job" })).is_err());
    }
}
