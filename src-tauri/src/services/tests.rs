use super::*;
use std::{
    collections::HashMap,
    io::{Read, Write},
    net::TcpListener,
    sync::mpsc,
    thread,
};

#[derive(Default)]
struct MemoryCredentials(
    Mutex<HashMap<String, String>>,
    std::sync::atomic::AtomicBool,
);

impl CredentialStore for MemoryCredentials {
    fn get(&self, id: &str) -> Result<Option<String>, String> {
        Ok(self.0.lock().unwrap().get(id).cloned())
    }
    fn set(&self, id: &str, value: &str) -> Result<(), String> {
        self.0.lock().unwrap().insert(id.into(), value.into());
        Ok(())
    }
    fn remove(&self, id: &str) -> Result<(), String> {
        if self.1.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("test: keychain deletion denied".into());
        }
        self.0.lock().unwrap().remove(id);
        Ok(())
    }
}

fn service(timeout: Duration) -> (tempfile::TempDir, SettingsService, Arc<MemoryCredentials>) {
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(MemoryCredentials::default());
    let service =
        SettingsService::with_credentials(dir.path().into(), keys.clone(), timeout).unwrap();
    (dir, service, keys)
}

fn context() -> AdviceContext {
    AdviceContext {
        item_id: "item-cache".into(),
        snapshot_id: "scan-example".into(),
        evidence_ids: vec!["evidence-rule".into()],
        application_name: "示例应用".into(),
        category: "cache".into(),
        size_bytes: "2048".into(),
        recommendation: "建议清理".into(),
        impact: "下次启动时重建缓存。".into(),
        preconditions: vec!["应用已退出".into()],
        evidence: vec!["规则验证为可重建缓存".into()],
        question: None,
    }
}

fn model_answer() -> Value {
    json!({"schemaVersion":1,"itemId":"item-cache","snapshotId":"scan-example","evidenceIds":["evidence-rule"],"text":"这是可重新生成的缓存，请先确认应用已退出。"})
}

fn mock_server(
    status: &str,
    body: &str,
    delay: Duration,
) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    mock_server_with_headers(status, body, delay, "")
}

fn mock_server_with_headers(
    status: &str,
    body: &str,
    delay: Duration,
    headers: &str,
) -> (String, mpsc::Receiver<String>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let status = status.to_owned();
    let body = body.to_owned();
    let headers = headers.to_owned();
    let (send, receive) = mpsc::channel();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 2048];
        loop {
            let length = stream.read(&mut buffer).unwrap();
            if length == 0 {
                break;
            }
            bytes.extend_from_slice(&buffer[..length]);
            if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&bytes[..end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|n| n.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if bytes.len() >= end + 4 + content_length {
                    break;
                }
            }
        }
        let _ = send.send(String::from_utf8(bytes).unwrap());
        thread::sleep(delay);
        let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}", body.len());
        let _ = stream.write_all(response.as_bytes());
    });
    (format!("http://{address}/v1"), receive, handle)
}

#[test]
fn settings_survive_restart_without_persisting_keys() {
    let (dir, service, keys) = service(Duration::from_secs(2));
    let snapshot = service
        .save_provider(SaveProviderRequest {
            id: "openai".into(),
            model: "gpt-4.1-mini".into(),
            endpoint: "https://api.openai.com/v1".into(),
            api_key: Some("test-only-private-sentinel".into()),
            make_default: true,
        })
        .unwrap();
    assert!(snapshot.providers[0].has_key);
    service
        .update_preferences(
            Some("glacier".into()),
            Some(vec!["data".into(), "cache".into(), "cache".into()]),
        )
        .unwrap();
    let stored = fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(!stored.contains("test-only-private-sentinel"));
    assert!(!stored.contains("apiKey"));
    let restarted =
        SettingsService::with_credentials(dir.path().into(), keys.clone(), Duration::from_secs(2))
            .unwrap();
    let snapshot = restarted.get().unwrap();
    assert_eq!(snapshot.theme, "glacier");
    assert_eq!(snapshot.scope_ids, ["cache", "data"]);
    assert_eq!(snapshot.default_provider_id.as_deref(), Some("openai"));
    restarted.remove_provider("openai").unwrap();
    assert!(keys.get("openai").unwrap().is_none());
    assert!(restarted.get().unwrap().default_provider_id.is_none());
}

#[test]
fn rejects_unsafe_addresses_and_secret_rebinding() {
    assert!(validate_endpoint("http://api.example/v1").is_err());
    assert!(validate_endpoint("https://user:password@api.example/v1").is_err());
    assert!(validate_endpoint("https://api.example/v1?key=secret").is_err());
    assert!(validate_endpoint("http://127.0.0.1:11434/v1").is_ok());
    assert!(validate_endpoint("http://[::1]:11434/v1").is_ok());
    let (_dir, service, _) = service(Duration::from_secs(2));
    service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "local-model".into(),
            endpoint: "https://original.example/v1".into(),
            api_key: Some("test-only-secret".into()),
            make_default: true,
        })
        .unwrap();
    let error = service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "local-model".into(),
            endpoint: "https://different.example/v1".into(),
            api_key: None,
            make_default: true,
        })
        .err()
        .unwrap();
    assert!(error.contains("重新填写"));
    assert_eq!(
        service.get().unwrap().providers[0].endpoint,
        "https://original.example/v1"
    );
}

#[tokio::test]
async fn openai_compatible_advice_posts_only_trusted_summary() {
    let (_dir, service, _) = service(Duration::from_secs(2));
    let (endpoint, request, server) = mock_server(
        "200 OK",
        &json!({"choices":[{"message":{"content":model_answer().to_string()}}]}).to_string(),
        Duration::ZERO,
    );
    service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "local-model".into(),
            endpoint,
            api_key: None,
            make_default: true,
        })
        .unwrap();
    let result = service.advice(context()).await.unwrap();
    assert_eq!(result.size_bytes, "2048");
    assert_eq!(result.evidence_ids, ["evidence-rule"]);
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(request.starts_with("POST /v1/chat/completions "));
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let user = body["messages"][1]["content"].as_str().unwrap();
    let summary: Value = serde_json::from_str(user).unwrap();
    assert_eq!(summary["itemId"], "item-cache");
    assert!(summary.get("path").is_none());
    assert!(summary.get("apiKey").is_none());
    assert!(body.get("tools").is_none());
    server.join().unwrap();
}

#[tokio::test]
async fn anthropic_uses_messages_protocol_and_separate_key_header() {
    let (_dir, service, _) = service(Duration::from_secs(2));
    let (endpoint, request, server) = mock_server(
        "200 OK",
        &json!({"content":[{"type":"text","text":model_answer().to_string()}]}).to_string(),
        Duration::ZERO,
    );
    service
        .save_provider(SaveProviderRequest {
            id: "anthropic".into(),
            model: "test-model".into(),
            endpoint,
            api_key: Some("test-only-key".into()),
            make_default: true,
        })
        .unwrap();
    service.advice(context()).await.unwrap();
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(request.starts_with("POST /v1/messages "));
    assert!(request
        .to_ascii_lowercase()
        .contains("x-api-key: test-only-key"));
    assert!(request
        .to_ascii_lowercase()
        .contains("anthropic-version: 2023-06-01"));
    let body = request.split("\r\n\r\n").nth(1).unwrap();
    assert!(!body.contains("test-only-key"));
    assert!(serde_json::from_str::<Value>(body)
        .unwrap()
        .get("system")
        .is_some());
    server.join().unwrap();
}

#[tokio::test]
async fn connection_test_lists_models_without_paid_generation() {
    let (_dir, service, _) = service(Duration::from_secs(2));
    let (endpoint, request, server) = mock_server(
        "200 OK",
        r#"{"data":[{"id":"llama3.2:latest"}]}"#,
        Duration::ZERO,
    );
    let result = service
        .test_provider(TestProviderRequest {
            id: "ollama".into(),
            model: "llama3.2".into(),
            endpoint,
            api_key: None,
        })
        .await
        .unwrap();
    assert!(result.connected && result.model_available);
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(request.starts_with("GET /v1/models "));
    server.join().unwrap();
}

#[tokio::test]
async fn timeouts_and_provider_errors_do_not_leak_details() {
    let (_dir, service, _) = service(Duration::from_millis(80));
    let (endpoint, _, server) = mock_server("200 OK", r#"{"data":[]}"#, Duration::from_millis(200));
    let error = service
        .test_provider(TestProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint,
            api_key: None,
        })
        .await
        .err()
        .unwrap();
    assert!(error.contains("超时"));
    server.join().unwrap();
    let (endpoint, _, server) = mock_server(
        "401 Unauthorized",
        r#"{"error":{"message":"test-only-leaked-private-token"}}"#,
        Duration::ZERO,
    );
    let error = service
        .test_provider(TestProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint,
            api_key: None,
        })
        .await
        .err()
        .unwrap();
    assert!(!error.contains("test-only-leaked-private-token"));
    assert!(!error.contains("127.0.0.1"));
    server.join().unwrap();
}

#[test]
fn model_cannot_override_numeric_facts() {
    assert!(sanitize_answer("释放 900 GB，已经删除。".into()).is_err());
    assert!(sanitize_answer("仅解释用途，不改变文件状态。".into()).is_ok());
    let mut missing = context();
    missing.evidence_ids.clear();
    assert!(validate_context(&missing).is_err());
    assert!(validate_advice_answer(model_answer().to_string(), &context()).is_ok());
    let mut forged = model_answer();
    forged["evidenceIds"] = json!(["not-a-local-evidence"]);
    assert!(validate_advice_answer(forged.to_string(), &context()).is_err());
    let mut stale = model_answer();
    stale["snapshotId"] = json!("older-scan");
    assert!(validate_advice_answer(stale.to_string(), &context()).is_err());
    assert!(sanitize_answer("已清理完成，可以继续使用。".into()).is_err());
    assert!(sanitize_answer("请执行 sudo rm -rf ~/Library/Caches。".into()).is_err());
}

#[test]
fn credential_staging_preserves_old_pair_on_commit_failure_and_crash() {
    let (_dir, service, keys) = service(Duration::from_secs(2));
    let original = service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint: "https://old.example/v1".into(),
            api_key: Some("old-key".into()),
            make_default: true,
        })
        .unwrap();
    let original_account = original.providers[0].credential_id.clone().unwrap();
    // An uncommitted/staged account can survive a crash, but no persisted
    // configuration can accidentally select it by provider name.
    let orphan = format!("custom:{}", uuid::Uuid::new_v4());
    keys.set(&orphan, "uncommitted-key").unwrap();
    assert_eq!(
        service
            .saved_key(&service.get().unwrap().providers[0])
            .unwrap()
            .as_deref(),
        Some("old-key")
    );
    keys.remove(&orphan).unwrap();
    service
        .fail_next_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint: "https://new.example/v1".into(),
            api_key: Some("new-key".into()),
            make_default: true
        })
        .is_err());
    let after = service.get().unwrap();
    assert_eq!(after.providers[0].endpoint, "https://old.example/v1");
    assert_eq!(
        after.providers[0].credential_id.as_deref(),
        Some(original_account.as_str())
    );
    assert_eq!(keys.0.lock().unwrap().len(), 1);
    assert_eq!(
        keys.get(&original_account).unwrap().as_deref(),
        Some("old-key")
    );
}

#[test]
fn removal_commit_failure_keeps_key_and_failed_cleanup_is_retryable() {
    let (dir, service, keys) = service(Duration::from_secs(2));
    let original = service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint: "https://old.example/v1".into(),
            api_key: Some("private-key".into()),
            make_default: true,
        })
        .unwrap();
    let account = original.providers[0].credential_id.clone().unwrap();
    service
        .fail_next_write
        .store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(service.remove_provider("custom").is_err());
    assert_eq!(service.get().unwrap().providers.len(), 1);
    assert_eq!(keys.get(&account).unwrap().as_deref(), Some("private-key"));
    keys.1.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(service
        .remove_provider("custom")
        .err()
        .unwrap()
        .contains("清理未完成"));
    let stored = fs::read_to_string(dir.path().join("settings.json")).unwrap();
    assert!(stored.contains("_pendingCredentialDeletions"));
    assert!(!stored.contains("private-key"));
    assert!(!serde_json::to_string(&service.get().unwrap())
        .unwrap()
        .contains("_pendingCredentialDeletions"));
    keys.1.store(false, std::sync::atomic::Ordering::SeqCst);
    let restarted =
        SettingsService::with_credentials(dir.path().into(), keys.clone(), Duration::from_secs(2))
            .unwrap();
    restarted.remove_provider("custom").unwrap();
    assert!(keys.get(&account).unwrap().is_none());
    assert!(!fs::read_to_string(dir.path().join("settings.json"))
        .unwrap()
        .contains("_pendingCredentialDeletions"));
}

#[tokio::test]
async fn unreferenced_legacy_key_is_never_sent_to_new_endpoint() {
    let (_dir, service, keys) = service(Duration::from_secs(2));
    keys.set("custom", "orphaned-legacy-secret").unwrap();
    let (endpoint, request, server) =
        mock_server("200 OK", r#"{"data":[{"id":"model"}]}"#, Duration::ZERO);
    service
        .test_provider(TestProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint,
            api_key: None,
        })
        .await
        .unwrap();
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!request.to_ascii_lowercase().contains("authorization:"));
    assert!(!request.contains("orphaned-legacy-secret"));
    server.join().unwrap();
}

#[tokio::test]
async fn anthropic_connection_uses_model_retrieval_and_alias_resolution() {
    let (_dir, service, _) = service(Duration::from_secs(2));
    let (endpoint, request, server) = mock_server(
        "200 OK",
        r#"{"type":"model","id":"resolved-model","lifecycle":"active"}"#,
        Duration::ZERO,
    );
    let result = service
        .test_provider(TestProviderRequest {
            id: "anthropic".into(),
            model: "model-alias".into(),
            endpoint,
            api_key: Some("test-only-key".into()),
        })
        .await
        .unwrap();
    assert!(result.model_available);
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(request.starts_with("GET /v1/models/model-alias "));
    assert!(request
        .to_ascii_lowercase()
        .contains("x-api-key: test-only-key"));
    server.join().unwrap();
}

#[tokio::test]
async fn all_free_text_fields_are_redacted_without_losing_ordinary_names() {
    let (_dir, service, _) = service(Duration::from_secs(2));
    let (endpoint, request, server) = mock_server(
        "200 OK",
        &json!({"choices":[{"message":{"content":model_answer().to_string()}}]}).to_string(),
        Duration::ZERO,
    );
    service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint,
            api_key: None,
            make_default: true,
        })
        .unwrap();
    let mut context = context();
    context.application_name = "Adobe/Acrobat".into();
    context.impact = "无法访问 /Users/private-person/含 空格文件".into();
    context.preconditions = vec!["请检查：/unusual-root/秘密目录".into()];
    context.evidence = vec!["元数据读取失败：~/private-evidence".into()];
    context.question = Some("可否处理 C:\\Users\\person\\private-question？".into());
    service.advice(context).await.unwrap();
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    let body: Value = serde_json::from_str(request.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    let summary = body["messages"][1]["content"].as_str().unwrap();
    assert!(summary.contains("Adobe/Acrobat"));
    for private in [
        "private-person",
        "含 空格文件",
        "秘密目录",
        "private-evidence",
        "private-question",
    ] {
        assert!(!summary.contains(private));
    }
    server.join().unwrap();
}

#[test]
fn independent_service_instances_serialize_preferences_updates() {
    let (dir, first, keys) = service(Duration::from_secs(2));
    let second =
        SettingsService::with_credentials(dir.path().into(), keys, Duration::from_secs(2)).unwrap();
    let guard = first.lock_settings().unwrap();
    let (send, receive) = mpsc::channel();
    let writer = thread::spawn(move || {
        second
            .update_preferences(Some("moon".into()), None)
            .unwrap();
        send.send(()).unwrap();
    });
    assert!(receive.recv_timeout(Duration::from_millis(80)).is_err());
    let mut current = first.read_unlocked().unwrap();
    current.scope_ids = vec!["data".into()];
    first.write_unlocked(&current).unwrap();
    drop(guard);
    receive.recv_timeout(Duration::from_secs(2)).unwrap();
    writer.join().unwrap();
    let result = first.get().unwrap();
    assert_eq!(result.theme, "moon");
    assert_eq!(result.scope_ids, ["data"]);
}

#[test]
fn bounded_settings_read_and_duplicate_evidence_are_rejected() {
    let (dir, service, _) = service(Duration::from_secs(2));
    fs::write(dir.path().join("settings.json"), vec![b' '; 128 * 1024 + 1]).unwrap();
    assert!(service.get().err().unwrap().contains("大小限制"));
    let mut duplicate = context();
    duplicate
        .evidence_ids
        .push(duplicate.evidence_ids[0].clone());
    duplicate.evidence.push("another fact".into());
    assert!(validate_context(&duplicate).is_err());
}

#[test]
fn anonymous_local_provider_can_change_origin_without_inventing_a_key() {
    let (_dir, service, keys) = service(Duration::from_secs(2));
    service
        .save_provider(SaveProviderRequest {
            id: "ollama".into(),
            model: "local-model".into(),
            endpoint: "http://127.0.0.1:11434/v1".into(),
            api_key: None,
            make_default: true,
        })
        .unwrap();
    let changed = service
        .save_provider(SaveProviderRequest {
            id: "ollama".into(),
            model: "local-model".into(),
            endpoint: "http://127.0.0.1:11435/v1".into(),
            api_key: None,
            make_default: true,
        })
        .unwrap();
    assert_eq!(changed.providers[0].endpoint, "http://127.0.0.1:11435/v1");
    assert!(!changed.providers[0].has_key);
    assert!(keys.0.lock().unwrap().is_empty());
}

#[test]
fn credentials_and_origin_are_copied_under_one_lock_during_rotation() {
    struct BlockingCredentials {
        inner: MemoryCredentials,
        hook: Mutex<Option<(String, mpsc::Sender<()>, mpsc::Receiver<()>)>>,
    }
    impl CredentialStore for BlockingCredentials {
        fn get(&self, id: &str) -> Result<Option<String>, String> {
            let hook = {
                let mut slot = self.hook.lock().unwrap();
                match slot.take() {
                    Some(hook) if hook.0 == id => Some(hook),
                    other => {
                        *slot = other;
                        None
                    }
                }
            };
            if let Some((_, entered, resume)) = hook {
                entered.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(3)).unwrap();
            }
            self.inner.get(id)
        }
        fn set(&self, id: &str, key: &str) -> Result<(), String> {
            self.inner.set(id, key)
        }
        fn remove(&self, id: &str) -> Result<(), String> {
            self.inner.remove(id)
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let keys = Arc::new(BlockingCredentials {
        inner: MemoryCredentials::default(),
        hook: Mutex::new(None),
    });
    let service = Arc::new(
        SettingsService::with_credentials(dir.path().into(), keys.clone(), Duration::from_secs(2))
            .unwrap(),
    );
    let (old_endpoint, request, server) =
        mock_server("200 OK", r#"{"data":[{"id":"model"}]}"#, Duration::ZERO);
    let original = service
        .save_provider(SaveProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint: old_endpoint.clone(),
            api_key: Some("old-origin-key".into()),
            make_default: true,
        })
        .unwrap();
    let (entered_send, entered) = mpsc::channel();
    let (resume, resume_receive) = mpsc::channel();
    *keys.hook.lock().unwrap() = Some((
        original.providers[0].credential_id.clone().unwrap(),
        entered_send,
        resume_receive,
    ));
    let reading = service.clone();
    let reader = thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(reading.test_provider(TestProviderRequest {
                id: "custom".into(),
                model: "model".into(),
                endpoint: old_endpoint,
                api_key: None,
            }))
            .unwrap()
    });
    entered.recv_timeout(Duration::from_secs(2)).unwrap();
    let writing = service.clone();
    let (done_send, done) = mpsc::channel();
    let writer = thread::spawn(move || {
        writing
            .save_provider(SaveProviderRequest {
                id: "custom".into(),
                model: "model".into(),
                endpoint: "https://new-origin.example/v1".into(),
                api_key: Some("new-origin-key".into()),
                make_default: true,
            })
            .unwrap();
        done_send.send(()).unwrap();
    });
    assert!(done.recv_timeout(Duration::from_millis(80)).is_err());
    resume.send(()).unwrap();
    assert!(reader.join().unwrap().model_available);
    done.recv_timeout(Duration::from_secs(2)).unwrap();
    writer.join().unwrap();
    let request = request.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(request
        .to_ascii_lowercase()
        .contains("authorization: bearer old-origin-key"));
    assert!(!request.contains("new-origin-key"));
    server.join().unwrap();
}

#[tokio::test]
async fn redirects_do_not_forward_keys_and_large_responses_are_rejected() {
    let (_dir, service, _) = service(Duration::from_secs(2));
    let target = TcpListener::bind("127.0.0.1:0").unwrap();
    target.set_nonblocking(true).unwrap();
    let location = format!(
        "Location: http://{}/collect\r\n",
        target.local_addr().unwrap()
    );
    let (endpoint, request, server) =
        mock_server_with_headers("302 Found", "{}", Duration::ZERO, &location);
    let error = service
        .test_provider(TestProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint,
            api_key: Some("private-test-key".into()),
        })
        .await
        .err()
        .unwrap();
    assert!(error.contains("HTTP 302"));
    assert!(!error.contains("private-test-key"));
    assert!(request
        .recv_timeout(Duration::from_secs(2))
        .unwrap()
        .contains("private-test-key"));
    assert!(matches!(
        target.accept().err().unwrap().kind(),
        std::io::ErrorKind::WouldBlock
    ));
    server.join().unwrap();
    let (endpoint, _, server) =
        mock_server("200 OK", &" ".repeat(MAX_RESPONSE + 1), Duration::ZERO);
    let error = service
        .test_provider(TestProviderRequest {
            id: "custom".into(),
            model: "model".into(),
            endpoint,
            api_key: None,
        })
        .await
        .err()
        .unwrap();
    assert!(error.contains("大小限制"));
    server.join().unwrap();
}

#[test]
fn settings_leaf_links_hardlinks_and_fifos_fail_without_touching_targets() {
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir().unwrap();
    let external = directory.path().join("outside");
    fs::create_dir(&external).unwrap();
    let sentinel = external.join("sentinel");
    fs::write(&sentinel, b"outside-private-data").unwrap();
    let linked = directory.path().join("linked-settings");
    symlink(&external, &linked).unwrap();
    assert!(SettingsService::with_credentials(
        linked,
        Arc::new(MemoryCredentials::default()),
        Duration::from_secs(1)
    )
    .is_err());
    assert!(!external.join(".settings.lock").exists());
    for leaf in [".settings.lock", "settings.json"] {
        for kind in ["symlink", "hardlink", "fifo"] {
            let temp = tempfile::tempdir().unwrap();
            let target = temp.path().join(leaf);
            match kind {
                "symlink" => symlink(&sentinel, &target).unwrap(),
                "hardlink" => fs::hard_link(&sentinel, &target).unwrap(),
                _ => {
                    let name = CString::new(target.as_os_str().as_encoded_bytes()).unwrap();
                    assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
                }
            }
            let started = Instant::now();
            assert!(
                SettingsService::with_credentials(
                    temp.path().into(),
                    Arc::new(MemoryCredentials::default()),
                    Duration::from_secs(1)
                )
                .is_err(),
                "{kind} {leaf}"
            );
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(fs::read(&sentinel).unwrap(), b"outside-private-data");
        }
    }
}

#[test]
fn settings_operations_remain_bound_to_original_directory_after_replacement() {
    use std::os::unix::fs::symlink;
    let parent = tempfile::tempdir().unwrap();
    let settings = parent.path().join("Settings");
    let service = SettingsService::with_credentials(
        settings.clone(),
        Arc::new(MemoryCredentials::default()),
        Duration::from_secs(1),
    )
    .unwrap();
    let original = parent.path().join("original");
    fs::rename(&settings, &original).unwrap();
    let outside = parent.path().join("outside");
    fs::create_dir(&outside).unwrap();
    symlink(&outside, &settings).unwrap();
    service
        .update_preferences(Some("ocean".into()), None)
        .unwrap();
    assert!(!outside.join("settings.json").exists());
    assert!(!outside.join(".settings.lock").exists());
    assert!(original.join("settings.json").exists());
    assert_eq!(service.get().unwrap().theme, "ocean");
}
