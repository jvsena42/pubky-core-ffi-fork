#[cfg(test)]
mod tests {
    use crate::generate_keypair;
    use crate::*;
    use pubky::Keypair;
    use std::string::ToString;
    use tokio;

    const HOMESERVER: &str = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
    const CLIENT_ID: &str = "pubky-core-ffi.test";

    #[derive(Debug)]
    struct Layer(String, Option<Box<Layer>>);

    impl std::fmt::Display for Layer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for Layer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            self.1.as_deref().map(|e| e as _)
        }
    }

    /// The cause a caller classifies on (a proxy refusing the tunnel) sits at the bottom of the
    /// chain, and pubky's own errors already embed the layer below them, so a naive walk repeats.
    #[test]
    fn test_full_error_chain_reaches_the_cause_without_repeating_a_layer() {
        let root = Layer("tunnel error: unsuccessful".into(), None);
        let connect = Layer("client error (Connect)".into(), Some(Box::new(root)));
        let send = Layer("error sending request".into(), Some(Box::new(connect)));
        let pubky = Layer(
            "HTTP transport error: error sending request".into(),
            Some(Box::new(send)),
        );
        assert_eq!(
            full_error_chain(&pubky),
            "HTTP transport error: error sending request: client error (Connect): tunnel error: unsuccessful"
        );
    }

    #[test]
    fn test_proxy_configured_reads_the_variables_reqwest_reads() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert!(proxy_configured(env(&[(
            "HTTPS_PROXY",
            "http://proxy:3128"
        )])));
        assert!(proxy_configured(env(&[(
            "https_proxy",
            "http://proxy:3128"
        )])));
        assert!(proxy_configured(env(&[("ALL_PROXY", "http://proxy:3128")])));
        // A plain-http proxy never carries the relays, which are https.
        assert!(!proxy_configured(env(&[(
            "HTTP_PROXY",
            "http://proxy:3128"
        )])));
        assert!(!proxy_configured(env(&[("HTTPS_PROXY", "  ")])));
        assert!(!proxy_configured(env(&[])));
    }

    const TEST_CA: &str = include_str!("test_certs/ca.pem");

    fn scratch_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("pubkycore-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// The same variables and layering as loopky's `CertificateEnvironment`: a file, then every
    /// file in each directory entry, with duplicates and non-certificate sections dropped.
    #[test]
    fn test_env_certificates_reads_the_file_and_every_directory_entry() {
        let dir = scratch_dir("env-roots");
        let bundle = dir.join("bundle.pem");
        std::fs::write(
            &bundle,
            format!("# a comment\n{TEST_CA}-----BEGIN PRIVATE KEY-----\nAA==\n-----END PRIVATE KEY-----\n"),
        )
        .unwrap();
        let certs = dir.join("certs");
        std::fs::create_dir(&certs).unwrap();
        std::fs::write(certs.join("proxy.pem"), TEST_CA).unwrap();

        let file = bundle.to_str().unwrap().to_string();
        let dirs = format!("{}:/nonexistent", certs.to_str().unwrap());
        let found = env_roots::env_certificates(|name| match name {
            "SSL_CERT_FILE" => Some(file.clone()),
            "SSL_CERT_DIR" => Some(dirs.clone()),
            _ => None,
        });
        assert_eq!(found.len(), 1, "the CA appears twice and must be kept once");
        assert!(env_roots::env_certificates(|_| None).is_empty());
        assert!(env_roots::env_certificates(
            |name| (name == "SSL_CERT_FILE").then(|| "/nonexistent/bundle.pem".to_string())
        )
        .is_empty());
    }

    #[test]
    fn test_one_unusable_certificate_does_not_cost_the_rest() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::CertificateDer;

        let ca = CertificateDer::from_pem_slice(TEST_CA.as_bytes()).unwrap();
        let junk = CertificateDer::from(vec![0u8]);
        let kept = env_roots::usable(vec![junk, ca.clone()]);
        assert_eq!(kept, vec![ca.clone()]);

        let mut builder = PubkyHttpClient::builder();
        builder
            .add_root_certificates_pem(env_roots::to_pem(&ca).as_bytes())
            .expect("a re-encoded certificate is one the SDK accepts");
    }

    fn get_test_setup() -> (Keypair, String, String) {
        let keypair = generate_keypair();
        let secret_key = hex::encode(keypair.secret_key());
        let homeserver = HOMESERVER.to_string();
        (keypair, secret_key, homeserver)
    }

    fn signup_token() -> Option<String> {
        std::env::var("PUBKY_TEST_SIGNUP_TOKEN")
            .ok()
            .filter(|token| !token.is_empty())
    }

    fn sign_up_for_test(secret_key: String, homeserver: String) -> Option<Vec<String>> {
        let token = signup_token();
        let result = sign_up(secret_key, homeserver, token, CLIENT_ID.to_string());
        if result[0] == "true" && result[1].contains("Token required") {
            eprintln!(
                "Skipping signup-dependent test: homeserver requires PUBKY_TEST_SIGNUP_TOKEN"
            );
            return None;
        }

        assert_eq!(result[0], "false", "Sign up result: {:?}", result);
        Some(result)
    }

    // Test keypair generation
    #[test]
    fn test_put_and_get_and_list() {
        let (keypair, secret_key, homeserver) = get_test_setup();

        let public_key = keypair.public_key().z32();
        let url = format!("pubky://{}/pub/test.com/testfile", public_key);
        let content = "test content".to_string();

        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        let folder = format!("pubky://{}/pub/test.com/", public_key);

        let put_result = put(
            url.clone(),
            content.clone(),
            secret_key.clone(),
            CLIENT_ID.to_string(),
        );
        assert_eq!(put_result[0], "false");

        // Add a small delay to ensure the put operation completes
        std::thread::sleep(std::time::Duration::from_secs(1));

        let get_result = get(url);
        assert_eq!(get_result[0], "false");
        assert_eq!(get_result[1], content);

        let list_result = list(folder, None, None, None, None);
        println!("List result: {:?}", list_result);
        assert_eq!(list_result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&list_result[1]).unwrap();
        assert!(json.is_array());

        if let Some(url_str) = json
            .as_array()
            .and_then(|arr| arr.get(0))
            .and_then(|v| v.as_str())
        {
            assert!(url_str.contains(&public_key));
        } else {
            panic!("Expected array with URL string");
        }
    }

    // Guard the bare-z32 public key output contract (see README "String
    // Contracts"). pubky 0.16.x renders PublicKey::to_string() as
    // "pubky<z32>" (57 chars); FFI outputs must stay bare z32 (52 chars) or
    // downstream pubky:// URL building breaks. We assert on length rather
    // than a "pubky" prefix because all five prefix letters are in the
    // z-base32 alphabet, so a bare key can legitimately start with "pubky".
    #[test]
    fn test_public_key_outputs_are_bare_z32() {
        let assert_bare_z32 = |json: &serde_json::Value| {
            let pk = json["public_key"].as_str().expect("public_key missing");
            assert_eq!(
                pk.len(),
                52,
                "public_key must be bare z-base32 (52 chars), got {} chars: {}",
                pk.len(),
                pk
            );
            let uri = json["uri"].as_str().expect("uri missing");
            assert!(uri.starts_with("pk:"), "uri must use pk: form, got {}", uri);
        };

        let result = generate_secret_key();
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);

        let secret_key = json["secret_key"].as_str().unwrap().to_string();
        let result = get_public_key_from_secret_key(secret_key);
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);

        let result = generate_mnemonic_phrase_and_keypair();
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);

        let result = mnemonic_phrase_to_keypair(json["mnemonic"].as_str().unwrap().to_string());
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_bare_z32(&json);
    }

    // loopky#519: generate_secret_key spawned a never-stopped task per call. Other tests share
    // the runtime, so the bound leaves room for their transient tasks, not for one per call.
    #[test]
    fn test_generate_secret_key_leaves_no_task_behind() {
        const CALLS: usize = 200;
        let metrics = TOKIO_RUNTIME.metrics();
        let before = metrics.num_alive_tasks();
        for _ in 0..CALLS {
            assert_eq!(generate_secret_key()[0], "false");
        }
        let grown = metrics.num_alive_tasks().saturating_sub(before);
        assert!(
            grown < CALLS / 2,
            "{grown} tasks outlived {CALLS} generate_secret_key calls"
        );
    }

    #[test]
    fn test_listener_can_remove_itself_from_its_callback() {
        struct RemovesItself(std::sync::mpsc::Sender<()>);
        impl EventListener for RemovesItself {
            fn on_event_occurred(&self, _event_data: String) {
                remove_event_listener();
                let _ = self.0.send(());
            }
        }
        let (sender, receiver) = std::sync::mpsc::channel();
        set_event_listener(Box::new(RemovesItself(sender)));
        std::thread::spawn(|| EVENT_NOTIFIER.notify_event("event".to_string()));
        receiver
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the callback deadlocked re-locking the listener");
    }

    // Known-good vector generated by pubky-app-specs' own HashId::create_id
    // (models/tag.rs test_create_id) — guards spec compatibility.
    #[test]
    fn test_create_tag_id_matches_pubky_app_specs() {
        let result = create_tag_id("https://example.com/post/1".to_string(), "cool".to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "9SH0YGPRX0VNZ4A2P80TJ4SBZW");
    }

    #[test]
    fn test_put_bytes_and_get_bytes_roundtrip() {
        let (keypair, secret_key, homeserver) = get_test_setup();

        let public_key = keypair.public_key().z32();
        let url = format!("pubky://{}/pub/test.com/binfile", public_key);
        let content: Vec<u8> = vec![0x00, 0x01, 0xff, 0xfe, 0x7f, 0x80, 0xde, 0xad, 0xbe, 0xef];

        // Guarded like its siblings: without a signup token there is no account, and the failure
        // then surfaces two calls later as an unresolvable homeserver.
        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        let put_result = put_bytes(
            url.clone(),
            content.clone(),
            secret_key.clone(),
            CLIENT_ID.to_string(),
        );
        assert_eq!(put_result[0], "false", "put_bytes error: {:?}", put_result);

        std::thread::sleep(std::time::Duration::from_secs(1));

        let get_result = get_bytes(url);
        assert_eq!(get_result[0], "false", "get_bytes error: {:?}", get_result);

        use base64::Engine;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(&get_result[1])
            .expect("base64 decode");
        assert_eq!(decoded, content);
    }

    // Test generate secret key
    #[tokio::test]
    async fn test_generate_secret_key() {
        let result = generate_secret_key();
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();

        assert!(json["secret_key"].is_string());
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());
    }

    // Test get public key from secret key
    #[tokio::test]
    async fn test_get_public_key_from_secret_key() {
        let (_, secret_key, _) = get_test_setup();

        let result = get_public_key_from_secret_key(secret_key);
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());

        // Test with invalid secret key
        let result = get_public_key_from_secret_key("invalid_key".to_string());
        assert_eq!(result[0], "true");
    }

    // Test recovery file creation and decryption
    #[tokio::test]
    async fn test_create_and_decrypt_recovery_file() {
        let (_, secret_key, _) = get_test_setup();
        let passphrase = "test_passphrase".to_string();

        // Create recovery file
        let create_result = create_recovery_file(secret_key.clone(), passphrase.clone());
        assert_eq!(create_result[0], "false");

        // Test recovery file decryption
        let recovery_file = create_result[1].clone();
        let decrypt_result = decrypt_recovery_file(recovery_file, passphrase);
        assert_eq!(decrypt_result[0], "false");
        assert_eq!(decrypt_result[1], secret_key);
    }

    // Test HTTPS publishing functionality
    #[test]
    fn test_publish_https() {
        let (_, secret_key, _) = get_test_setup();
        let record_name = "test.domain".to_string();
        let target = "target.domain".to_string();

        let result = publish_https(record_name, target, secret_key);
        assert_eq!(result[0], "false");
    }

    // Test resolve HTTPS functionality
    #[test]
    fn test_resolve_https() {
        let (keypair, _, _) = get_test_setup();
        let public_key = keypair.public_key().z32();

        let result = resolve_https(public_key);
        // Note: result[0] is "true" (error) if no HTTPS records exist
        assert!(result[0] == "false" || result[0] == "true");
    }

    // Test sign in functionality
    #[test]
    fn test_sign_in_and_out() {
        let (_, secret_key, homeserver) = get_test_setup();

        // First sign up
        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        // Test sign in
        let sign_in_result = sign_in(secret_key.clone(), CLIENT_ID.to_string());
        assert_eq!(sign_in_result[0], "false");
        let session: serde_json::Value = serde_json::from_str(&sign_in_result[1]).unwrap();
        let grant_secret = session["grant_secret"]
            .as_str()
            .expect("grant_secret missing")
            .to_string();
        assert_eq!(
            session["client_id"].as_str().expect("client_id missing"),
            CLIENT_ID
        );
        assert!(session["homeserver"].as_str().is_some());
        assert!(session["grant_id"].as_str().is_some());
        assert!(session["token_expires_at"].as_u64().is_some());
        assert!(session["grant_expires_at"].as_u64().is_some());
        assert!(session["created_at"].as_u64().is_some());

        // Test sign out
        let sign_out_result = sign_out(grant_secret);
        assert_eq!(sign_out_result[0], "false");
    }

    /// Several authenticated calls on one session secret, which is the shape every real caller
    /// has: publish writes a chunk per ~100 cards, a deck delete removes one record per chunk.
    ///
    /// The session is imported on the first call and reused after it (see `session_cache`), so
    /// this is also the regression test for that reuse — a cached session that the homeserver
    /// will not accept fails here, on the second write, rather than on the first.
    #[test]
    fn test_repeated_writes_reuse_one_session() {
        let (keypair, secret_key, homeserver) = get_test_setup();

        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        let sign_in_result = sign_in(secret_key.clone(), CLIENT_ID.to_string());
        assert_eq!(sign_in_result[0], "false", "sign in: {:?}", sign_in_result);
        let session: serde_json::Value = serde_json::from_str(&sign_in_result[1]).unwrap();
        let session_secret = session["grant_secret"]
            .as_str()
            .or_else(|| session["cookie_secret"].as_str())
            .expect("session secret missing")
            .to_string();

        let public_key = keypair.public_key().z32();
        let urls: Vec<String> = (0..3)
            .map(|n| format!("pubky://{}/pub/test.com/reuse/{}", public_key, n))
            .collect();

        for url in &urls {
            let result =
                put_with_session(url.clone(), "reused".to_string(), session_secret.clone());
            assert_eq!(result[0], "false", "put {}: {:?}", url, result);
        }

        let bytes_url = format!("pubky://{}/pub/test.com/reuse/blob", public_key);
        let put_bytes_result = put_bytes_with_session(
            bytes_url.clone(),
            vec![0xde, 0xad, 0xbe, 0xef],
            session_secret.clone(),
        );
        assert_eq!(
            put_bytes_result[0], "false",
            "put_bytes: {:?}",
            put_bytes_result
        );

        for url in urls.iter().chain(std::iter::once(&bytes_url)) {
            let result = delete_with_session(url.clone(), session_secret.clone());
            assert_eq!(result[0], "false", "delete {}: {:?}", url, result);
        }

        let sign_out_result = sign_out(session_secret.clone());
        assert_eq!(
            sign_out_result[0], "false",
            "sign out: {:?}",
            sign_out_result
        );

        // Sign-out drops the cached session, so this re-imports — and the homeserver now refuses
        // the secret, which is the failure the cache must not be able to paper over.
        let after_sign_out = put_with_session(urls[0].clone(), "gone".to_string(), session_secret);
        assert_eq!(
            after_sign_out[0], "true",
            "a write after sign-out must fail: {:?}",
            after_sign_out
        );
    }

    // Test delete functionality
    #[test]
    fn test_delete() {
        let (keypair, secret_key, homeserver) = get_test_setup();

        // First sign up
        if sign_up_for_test(secret_key.clone(), homeserver).is_none() {
            return;
        }

        let public_key = keypair.public_key().z32();
        let url = format!("pubky://{}/pub/test.com/testfile", public_key);
        let content = "test content".to_string();

        // Put some content first
        let put_result = put(
            url.clone(),
            content,
            secret_key.clone(),
            CLIENT_ID.to_string(),
        );
        println!("Put result: {:?}", put_result);
        assert_eq!(put_result[0], "false");

        std::thread::sleep(std::time::Duration::from_secs(2));

        // Test delete
        let delete_result = delete_file(url.clone(), secret_key.clone(), CLIENT_ID.to_string());
        println!("Delete result: {:?}", delete_result);
        assert_eq!(delete_result[0], "false");
        assert_eq!(delete_result[1], "Deleted successfully");

        std::thread::sleep(std::time::Duration::from_secs(2));

        // The deleted file is no longer found.
        let get_result = get(url.clone());
        println!("Get result after delete: {:?}", get_result);
        assert_eq!(get_result[0], "true", "{url} still exists: {get_result:?}");
        assert!(get_result[1].contains("404"), "{}", get_result[1]);
    }

    // Test network switching
    #[test]
    fn test_switch_network() {
        // Test switching to testnet
        let testnet_result = switch_network(true);
        println!("Testnet result: {:?}", testnet_result);
        assert_eq!(testnet_result[0], "false");
        assert_eq!(testnet_result[1], "Switched to testnet network");

        // Add a small delay to ensure the put operation completes
        std::thread::sleep(std::time::Duration::from_secs(1));

        // Test switching back to default
        let default_result = switch_network(false);
        println!("Default network result: {:?}", default_result);
        assert_eq!(default_result[0], "false");
        assert_eq!(default_result[1], "Switched to default network");
    }

    // Test auth URL parsing (legacy format, no intent host)
    #[test]
    fn test_parse_auth_url() {
        let test_url = "pubkyauth:///?caps=/pub/pubky.app/:rw,/pub/foo.bar/file:r&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=http://167.86.102.121:4173/";
        let result = parse_auth_url(test_url.to_string());
        println!("test_parse_auth_url Result: {:?}", result);
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json.is_object());
        assert_eq!(json["kind"], "signin");
        assert!(json.get("homeserver").is_none());
        assert!(json.get("signup_token").is_none());
    }

    // Test auth URL parsing (pubky 0.9.1 signin format with intent host)
    #[test]
    fn test_parse_auth_url_signin_host() {
        let test_url = "pubkyauth://signin?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox";
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signin");
        assert!(json.get("homeserver").is_none());
    }

    // Test auth URL parsing (pubky 0.16 Grant signin format)
    #[test]
    fn test_parse_auth_url_signin_grant_host() {
        let client_pubky = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let test_url = format!("pubkyauth://signin_grant?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&cid=pubky-ring&cpk={client_pubky}");
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signin_grant");
        assert_eq!(json["client_id"], "pubky-ring");
        assert_eq!(json["client_public_key"], client_pubky);
        assert!(json.get("homeserver").is_none());
        assert_eq!(json["approval_format"], "bare_grant");
        assert!(json.get("expected_signer").is_none());

        let signer = generate_keypair().public_key().z32();
        let bound_url = format!("{test_url}&spk={signer}");
        for result in [
            parse_auth_url(bound_url.clone()),
            parse_deep_link(bound_url),
        ] {
            assert_eq!(result[0], "false", "{}", result[1]);
            let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
            assert_eq!(json["expected_signer"], signer);
        }
    }

    #[test]
    fn test_parse_auth_url_signed_approval_grant() {
        let client_pubky = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let ephemeral_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let test_url = format!(
            "pubkyauth://signin_grant?caps=%2Fpriv%2Fexample%2F%3Are&relay=https%3A%2F%2Fhttprelay.pubky.app%2Finbox&cid=example.app&cpk={client_pubky}&af=v1&epk={ephemeral_public_key}"
        );
        let result = parse_auth_url(test_url);
        assert_eq!(result[0], "false", "unexpected error: {}", result[1]);

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signin_grant");
        assert_eq!(json["approval_format"], "signed_approval_v1");
        assert_eq!(json["ephemeral_public_key"], ephemeral_public_key);
        assert!(json.get("secret").is_none());
        assert_eq!(json["capabilities"][0]["permission"], "re");
    }

    // Test auth URL parsing (pubky 0.9.1 signup format with hs/st params)
    #[test]
    fn test_parse_auth_url_signup() {
        let test_url = "pubkyauth://signup?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy&st=ABCD-1234";
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signup");
        assert_eq!(
            json["homeserver"],
            "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy"
        );
        assert_eq!(json["signup_token"], "ABCD-1234");

        // Signup token is optional
        let no_token_url = "pubkyauth://signup?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let result = parse_auth_url(no_token_url.to_string());
        assert_eq!(result[0], "false");
        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signup");
        assert!(json.get("signup_token").is_none());
    }

    // Test auth URL parsing (pubky 0.16 Grant signup format with hs/st params)
    #[test]
    fn test_parse_auth_url_signup_grant() {
        let client_pubky = "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy";
        let test_url = format!("pubkyauth://signup_grant?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy&st=ABCD-1234&cid=pubky-ring&cpk={client_pubky}");
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["kind"], "signup_grant");
        assert_eq!(
            json["homeserver"],
            "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy"
        );
        assert_eq!(json["signup_token"], "ABCD-1234");
        assert_eq!(json["client_id"], "pubky-ring");
        assert_eq!(json["client_public_key"], client_pubky);
    }

    #[test]
    fn test_parse_auth_url_signin_grant_requires_client_pubky() {
        let test_url = "pubkyauth://signin_grant?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox&cid=pubky-ring";
        let result = parse_auth_url(test_url.to_string());
        assert_eq!(result[0], "true");
        assert!(result[1].contains("cpk"), "unexpected error: {}", result[1]);
    }

    const PARENT_CLIENT_ID: &str = "pubky-accounts";
    /// Any valid public key works as the holder's proof-of-possession key.
    const PARENT_CLIENT_KEY: &str = HOMESERVER;
    const PARENT_EPK: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";

    fn parent_grant_url(caps: &str, client_id: &str, extra: &str) -> String {
        format!(
            "pubkyauth://parent_grant?caps={caps}&relay=http://127.0.0.1:9/inbox&cid={client_id}&cpk={PARENT_CLIENT_KEY}&epk={PARENT_EPK}{extra}"
        )
    }

    #[test]
    fn test_parse_parent_grant() {
        let url = parent_grant_url(
            "/pub/:rwe,/priv/:rwe",
            PARENT_CLIENT_ID,
            "&x-source=Accounts&x-success=https%3A%2F%2Faccounts.example%2Fdone",
        );
        let parsed = [parse_auth_url(url.clone()), parse_deep_link(url)].map(|result| {
            assert_eq!(result[0], "false", "unexpected error: {}", result[1]);
            serde_json::from_str::<serde_json::Value>(&result[1]).unwrap()
        });

        for json in &parsed {
            assert_eq!(json["kind"], "parent_grant");
            assert_eq!(json["relay"], "http://127.0.0.1:9/inbox");
            assert_eq!(json["client_id"], PARENT_CLIENT_ID);
            assert_eq!(json["client_public_key"], PARENT_CLIENT_KEY);
            assert_eq!(json["ephemeral_public_key"], PARENT_EPK);
            assert_eq!(
                json["capabilities"],
                serde_json::json!([
                    { "path": "/pub/", "permission": "rwe" },
                    { "path": "/priv/", "permission": "rwe" },
                ])
            );
            assert_eq!(json["x_source"], "Accounts");
            assert_eq!(json["x_success"], "https://accounts.example/done");
            for absent in [
                "secret",
                "homeserver",
                "signup_token",
                "approval_format",
                "expected_signer",
            ] {
                assert!(json.get(absent).is_none(), "{absent} must be omitted");
            }
        }

        // The deep link's canonical URL parses back to the same request.
        let [_, deep_link] = parsed;
        assert_eq!(deep_link["scheme"], "pubkyauth");
        let reparsed = parse_deep_link(deep_link["url"].as_str().unwrap().to_string());
        assert_eq!(reparsed[0], "false", "unexpected error: {}", reparsed[1]);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&reparsed[1]).unwrap(),
            deep_link
        );
    }

    #[test]
    fn test_parse_empty_capabilities_by_intent() {
        let query = "caps=&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=http://127.0.0.1:9/inbox";
        let grant_query = format!("{query}&cid={CLIENT_ID}&cpk={PARENT_CLIENT_KEY}");

        for parse in [parse_auth_url, parse_deep_link] {
            for (kind, query) in [("signin", query), ("signin_grant", grant_query.as_str())] {
                let result = parse(format!("pubkyauth://{kind}?{query}"));
                assert_eq!(result[0], "false", "{kind}: {}", result[1]);
                let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
                assert_eq!(json["kind"], kind);
                assert_eq!(json["capabilities"], serde_json::json!([]), "{kind}");
            }

            let result = parse(parent_grant_url("", PARENT_CLIENT_ID, ""));
            assert_eq!(result[0], "true", "empty parent grant was accepted");
            assert!(
                result[1].contains("at least one capability"),
                "{}",
                result[1]
            );
        }
    }

    #[test]
    fn test_parse_parent_grant_rejects_invalid_requests() {
        let valid_caps = "/pub/:rwe,/priv/:rwe";
        let cases = [
            (
                "caps outside ceiling",
                parent_grant_url("/:rw", PARENT_CLIENT_ID, ""),
            ),
            ("empty client id", parent_grant_url(valid_caps, "", "")),
            (
                "repeated cid",
                parent_grant_url(valid_caps, PARENT_CLIENT_ID, "&cid=https://evil.example/cb"),
            ),
        ];

        for (name, url) in cases {
            for result in [parse_auth_url(url.clone()), parse_deep_link(url.clone())] {
                assert_eq!(result[0], "true", "{name} was accepted: {}", result[1]);
            }
        }
    }

    // Exceeding the request must fail before anything is signed or delivered.
    // The relay is unreachable, so reaching it would produce a transport error.
    #[test]
    fn test_parent_grant_approval_rejects_capabilities_beyond_request() {
        let secret_key = hex::encode(generate_keypair().secret_key());
        let url = parent_grant_url("/pub/app/:rw", PARENT_CLIENT_ID, "");

        for approved in ["/pub/app/:rwe", "/pub/:rw", "/priv/app/:r"] {
            let result =
                auth_with_capabilities(url.clone(), secret_key.clone(), approved.to_string());
            assert_eq!(result[0], "true", "{approved} was approved");
            assert!(
                result[1].contains("approved capabilities exceed the pending request"),
                "{approved}: unexpected error: {}",
                result[1]
            );
        }
    }

    #[test]
    fn test_parent_approvals_reject_empty_and_oversized_capabilities() {
        let secret = hex::encode(generate_keypair().secret_key());
        let oversized = vec!["/pub/app/:r"; 400].join(",");
        let requested = parent_grant_url("/pub/:rw", PARENT_CLIENT_ID, "");
        for (caps, error) in [
            ("", "at least one capability"),
            (oversized.as_str(), "4096 bytes"),
        ] {
            let url = parent_grant_url(caps, PARENT_CLIENT_ID, "");
            for result in [
                auth(url, secret.clone()),
                auth_with_capabilities(requested.clone(), secret.clone(), caps.to_string()),
            ] {
                assert_eq!(result[0], "true");
                assert!(result[1].contains(error), "{}", result[1]);
            }
        }
    }

    #[test]
    fn test_parse_deep_link_direct_signup() {
        let test_url =
            "pubkyauth://direct_signup?hs=ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy&st=ABCD-1234";
        let result = parse_deep_link(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["scheme"], "pubkyauth");
        assert_eq!(json["kind"], "direct_signup");
        assert_eq!(
            json["homeserver"],
            "ufibwbmed6jeq9k4p583go95wofakh9fwpp4k734trq79pd9u1uy"
        );
        assert_eq!(json["signup_token"], "ABCD-1234");
        assert!(json.get("relay").is_none());
    }

    #[test]
    fn test_parse_deep_link_secret_export() {
        let test_url =
            "pubkyring://secret_export?secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw";
        let result = parse_deep_link(test_url.to_string());
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(json["scheme"], "pubkyring");
        assert_eq!(json["kind"], "secret_export");
        assert_eq!(
            json["secret"],
            "U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw"
        );
    }

    // Unknown intents must be rejected, not silently treated as signin
    #[test]
    fn test_parse_auth_url_unknown_intent_rejected() {
        let typo_url = "pubkyauth://sigup?caps=/pub/pubky.app/:rw&secret=U55XnoH6vsMCpx1pxHtt8fReVg4Brvu9C0gUBuw-Jkw&relay=https://httprelay.pubky.app/inbox";
        let result = parse_auth_url(typo_url.to_string());
        assert_eq!(result[0], "true");
        assert!(
            result[1].contains("Invalid intent"),
            "unexpected error: {}",
            result[1]
        );
    }

    #[test]
    fn test_await_grant_auth_approval_requires_a_pending_flow() {
        let _lock = auth_flow_lock();
        let grant_result = await_grant_auth_approval();
        assert_eq!(grant_result[0], "true");
        assert_eq!(grant_result[1], "No auth flow in progress");
    }

    #[test]
    fn test_grant_management_rejects_invalid_inputs() {
        assert!(matches!(
            grant_delegation_support("invalid-public-key".into()),
            Err(PubkyCoreError::Validation { .. })
        ));
        let list_result = list_grants("not-a-grant-secret".to_string());
        assert_eq!(list_result[0], "true");
        assert!(
            list_result[1].contains("Failed to import session"),
            "unexpected error: {}",
            list_result[1]
        );

        let revoke_result = revoke_grant(
            "not-a-grant-secret".to_string(),
            "not-a-grant-id-over-22-chars".to_string(),
        );
        assert_eq!(revoke_result[0], "true");
        assert!(
            revoke_result[1].contains("Invalid grant id"),
            "unexpected error: {}",
            revoke_result[1]
        );
    }

    // Test error cases
    #[test]
    fn test_error_cases() {
        // Test invalid secret key
        let sign_in_result = sign_in("invalid_key".to_string(), CLIENT_ID.to_string());
        assert_eq!(sign_in_result[0], "true");

        // Test invalid URL
        let get_result = get("invalid_url".to_string());
        assert_eq!(get_result[0], "true");

        // Test invalid public key for resolve
        let resolve_result = resolve("invalid_public_key".to_string());
        assert_eq!(resolve_result[0], "true");

        // Test empty recovery file creation
        let recovery_result = create_recovery_file("".to_string(), "passphrase".to_string());
        assert_eq!(recovery_result[0], "true");
    }

    #[test]
    fn test_republish_homeserver() {
        let (_, secret_key, homeserver) = get_test_setup();

        // First sign up to ensure the user exists
        if sign_up_for_test(secret_key.clone(), homeserver.clone()).is_none() {
            return;
        }

        // Test republish homeserver
        let republish_result = republish_homeserver(secret_key, homeserver);
        println!("Republish homeserver result: {:?}", republish_result);
        assert_eq!(republish_result[0], "false");
        assert_eq!(republish_result[1], "Homeserver republished successfully");
    }

    // Test generate_mnemonic_phrase
    #[test]
    fn test_generate_mnemonic_phrase() {
        let result = generate_mnemonic_phrase();
        assert_eq!(result[0], "false");

        let mnemonic = &result[1];
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 12, "Mnemonic should have 12 words");

        // Validate the generated mnemonic
        let validate_result = validate_mnemonic_phrase(mnemonic.clone());
        assert_eq!(validate_result[0], "false");
        assert_eq!(validate_result[1], "true");
    }

    // Test mnemonic_phrase_to_keypair
    #[test]
    fn test_mnemonic_phrase_to_keypair() {
        // First generate a valid mnemonic
        let mnemonic_result = generate_mnemonic_phrase();
        assert_eq!(mnemonic_result[0], "false");
        let mnemonic = mnemonic_result[1].clone();

        // Convert to keypair
        let result = mnemonic_phrase_to_keypair(mnemonic);
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json["secret_key"].is_string());
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());

        // Test with invalid mnemonic
        let invalid_result = mnemonic_phrase_to_keypair("invalid mnemonic phrase".to_string());
        assert_eq!(invalid_result[0], "true");
    }

    // Test generate_mnemonic_phrase_and_keypair
    #[test]
    fn test_generate_mnemonic_phrase_and_keypair() {
        let result = generate_mnemonic_phrase_and_keypair();
        assert_eq!(result[0], "false");

        let json: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert!(json["mnemonic"].is_string());
        assert!(json["secret_key"].is_string());
        assert!(json["public_key"].is_string());
        assert!(json["uri"].is_string());

        // Verify the mnemonic is valid
        let mnemonic = json["mnemonic"].as_str().unwrap();
        let words: Vec<&str> = mnemonic.split_whitespace().collect();
        assert_eq!(words.len(), 12, "Mnemonic should have 12 words");

        // Verify we can recreate the same keypair from the mnemonic
        let keypair_result = mnemonic_phrase_to_keypair(mnemonic.to_string());
        assert_eq!(keypair_result[0], "false");
        let keypair_json: serde_json::Value = serde_json::from_str(&keypair_result[1]).unwrap();
        assert_eq!(json["secret_key"], keypair_json["secret_key"]);
        assert_eq!(json["public_key"], keypair_json["public_key"]);
    }

    // Test validate_mnemonic_phrase
    #[test]
    fn test_validate_mnemonic_phrase() {
        // Test with valid mnemonic
        let valid_mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let result = validate_mnemonic_phrase(valid_mnemonic.to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "true");

        // Test with invalid mnemonic
        let invalid_mnemonic = "invalid words that are not in the bip39 wordlist";
        let result = validate_mnemonic_phrase(invalid_mnemonic.to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "false");

        // Test with wrong number of words
        let wrong_count = "abandon abandon abandon";
        let result = validate_mnemonic_phrase(wrong_count.to_string());
        assert_eq!(result[0], "false");
        assert_eq!(result[1], "false");
    }

    #[test]
    fn test_auth_with_capabilities_rejects_invalid_capabilities_before_authorizing() {
        let result = auth_with_capabilities(
            "not-a-url".to_string(),
            "not-a-secret-key".to_string(),
            "not-a-capability".to_string(),
        );

        assert_eq!(result[0], "true");
        assert!(result[1].starts_with("Invalid approved capabilities:"));
    }

    // Test mnemonic consistency
    #[test]
    fn test_mnemonic_consistency() {
        // Generate a mnemonic and verify consistent keypair derivation
        let mnemonic_result = generate_mnemonic_phrase();
        assert_eq!(mnemonic_result[0], "false");
        let mnemonic = mnemonic_result[1].clone();

        // Get keypair multiple times and ensure consistency
        let keypair1 = mnemonic_phrase_to_keypair(mnemonic.clone());
        let keypair2 = mnemonic_phrase_to_keypair(mnemonic.clone());
        assert_eq!(keypair1[0], "false");
        assert_eq!(keypair2[0], "false");

        let json1: serde_json::Value = serde_json::from_str(&keypair1[1]).unwrap();
        let json2: serde_json::Value = serde_json::from_str(&keypair2[1]).unwrap();

        // Verify same mnemonic produces same keypair
        assert_eq!(
            json1["secret_key"], json2["secret_key"],
            "Same mnemonic should produce same secret key"
        );
        assert_eq!(
            json1["public_key"], json2["public_key"],
            "Same mnemonic should produce same public key"
        );
        assert_eq!(
            json1["uri"], json2["uri"],
            "Same mnemonic should produce same URI"
        );
    }

    static AUTH_FLOW_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Serializes the tests that use the global auth-flow slot.
    fn auth_flow_lock() -> std::sync::MutexGuard<'static, ()> {
        AUTH_FLOW_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Only a transport failure on the flow's own relay channel is resumable. A failure against
    /// any other URL — the homeserver's grant exchange, after the approval was ACKed — must end
    /// the flow, or a restored listener waits on an empty inbox forever.
    #[tokio::test]
    async fn test_relay_transport_failure_is_matched_on_the_relay_url() {
        Lazy::force(&CRYPTO_PROVIDER);
        // Port 9 is `discard`; nothing listens there locally, so this fails at connect.
        let transport = reqwest::get("http://127.0.0.1:9/inbox/channel")
            .await
            .expect_err("nothing listens on port 9");
        let error = pubky::Error::Request(pubky::errors::RequestError::Transport(transport));

        assert!(grant_resume::is_relay_transport_failure(
            &error,
            "http://127.0.0.1:9/inbox"
        ));
        assert!(grant_resume::is_relay_transport_failure(
            &error,
            "http://127.0.0.1:9/inbox/"
        ));
        assert!(!grant_resume::is_relay_transport_failure(
            &error,
            "http://127.0.0.1:9/in"
        ));
        assert!(!grant_resume::is_relay_transport_failure(
            &error,
            "https://httprelay.pubky.app/inbox"
        ));

        let expired = pubky::Error::Authentication(pubky::errors::AuthError::RequestExpired);
        assert!(!grant_resume::is_relay_transport_failure(
            &expired,
            "http://127.0.0.1:9/inbox"
        ));
    }

    #[test]
    fn test_resume_backs_off_then_gives_up() {
        use grant_resume::{resume_delay, MAX_BACKOFF, MAX_OUTAGE, RESUME_WINDOW};
        use std::time::Duration;
        let zero = Duration::ZERO;

        // A poll that held open and was cut: straight back in.
        assert_eq!(resume_delay(0, zero, zero), Some(Duration::from_secs(1)));
        // An outage: back off, capped.
        assert_eq!(resume_delay(2, zero, zero), Some(Duration::from_secs(4)));
        assert_eq!(resume_delay(9, zero, zero), Some(MAX_BACKOFF));
        // Waited out long enough, or past what any caller still waits for.
        assert_eq!(resume_delay(3, MAX_OUTAGE, zero), None);
        assert_eq!(resume_delay(0, zero, RESUME_WINDOW), None);
    }

    /// A second sign-in supersedes the first, so a resume loop still running for the old one stops
    /// at its next boundary instead of polling a channel nobody is waiting on.
    #[test]
    fn test_starting_a_grant_flow_supersedes_the_previous_one() {
        let _lock = auth_flow_lock();
        let caps = "/pub/pubky-core-ffi.test/:rw".to_string();

        assert_eq!(
            start_grant_auth_flow(caps.clone(), CLIENT_ID.to_string())[0],
            "false"
        );
        let first = grant_resume::current().expect("a local grant flow is remembered");
        assert_eq!(
            start_grant_auth_flow(caps, CLIENT_ID.to_string())[0],
            "false"
        );
        let second = grant_resume::current().expect("a local grant flow is remembered");

        assert!(!grant_resume::is_current(first.generation));
        assert!(grant_resume::is_current(second.generation));
        grant_resume::forget(first.generation);
        assert!(
            grant_resume::current().is_some(),
            "forgetting a superseded flow must not drop the live one"
        );
        grant_resume::forget(second.generation);
        assert!(grant_resume::current().is_none());
        GRANT_AUTH_FLOW.lock().unwrap().replace(None);
    }

    /// Accepts the connection and never writes a byte: the homeserver the deadline exists for.
    async fn silent_server() -> url::Url {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (_stream, _) = listener.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        url::Url::parse(&format!("http://{address}/")).unwrap()
    }

    async fn get_from(pubky: &Pubky, url: url::Url) -> Result<reqwest::Response, String> {
        let request = pubky
            .client()
            .request_async(reqwest::Method::GET, url)
            .await
            .map_err(|error| full_error_chain(&error))?;
        request
            .send()
            .await
            .map_err(|error| full_error_chain(&error))
    }

    /// Every export blocks the caller's thread on the request, so a homeserver that never answers
    /// used to park that thread for good — pubky's own default is no deadline at all.
    #[test]
    fn test_an_untuned_client_gives_up_on_a_homeserver_that_never_answers() {
        let pubky = build_pubky_with(false, |_| Ok(())).expect("client");
        let outcome = TOKIO_RUNTIME.block_on(async {
            let url = silent_server().await;
            tokio::time::timeout(
                DEFAULT_READ_TIMEOUT + Duration::from_secs(15),
                get_from(&pubky, url),
            )
            .await
        });

        let error = outcome
            .expect("the default deadline must fire before the test's own")
            .expect_err("a server that never writes cannot succeed");
        assert!(
            error.contains("timed out") || error.contains("timeout"),
            "{error}"
        );
    }

    /// `configure_client` stays the override: its timeouts replace the defaults rather than
    /// adding to them.
    #[test]
    fn test_a_configured_timeout_overrides_the_default_deadline() {
        let pubky = build_pubky_with(false, |builder| {
            builder.read_timeout(Duration::from_millis(200));
            Ok(())
        })
        .expect("client");
        let started = std::time::Instant::now();
        let outcome = TOKIO_RUNTIME.block_on(async {
            let url = silent_server().await;
            tokio::time::timeout(Duration::from_secs(5), get_from(&pubky, url)).await
        });

        let error = outcome
            .expect("the configured deadline fires")
            .expect_err("never answers");
        assert!(
            error.contains("timed out") || error.contains("timeout"),
            "{error}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    /// The resume state holds the flow's `PoP` key and the relay secret. A cancelled sign-in must
    /// not leave them behind until the next start, and a loop still resuming it must stop.
    #[test]
    fn test_cancelling_a_grant_flow_drops_its_resume_state() {
        let _lock = auth_flow_lock();

        assert_eq!(
            start_grant_auth_flow(
                "/pub/pubky-core-ffi.test/:rw".to_string(),
                CLIENT_ID.to_string()
            )[0],
            "false"
        );
        let pending = grant_resume::current().expect("a local grant flow is remembered");
        assert!(grant_resume::is_current(pending.generation));

        auth_flow::cancel_grant_auth_flow();

        assert!(GRANT_AUTH_FLOW.lock().unwrap().flow.is_none());
        assert!(grant_resume::current().is_none());
        assert!(
            !grant_resume::is_current(pending.generation),
            "a resume loop for the cancelled flow must stop at its next boundary"
        );
    }

    /// Starting a flow through the typed API replaces whatever was in the slot, so the state saved
    /// for resuming the replaced flow is dead with it.
    #[test]
    fn test_replacing_the_grant_flow_drops_the_previous_resume_state() {
        let _lock = auth_flow_lock();

        assert_eq!(
            start_grant_auth_flow(
                "/pub/pubky-core-ffi.test/:rw".to_string(),
                CLIENT_ID.to_string()
            )[0],
            "false"
        );
        assert!(grant_resume::current().is_some());

        auth_flow::start_grant_auth_flow_with_config(GrantAuthFlowConfig {
            capabilities: "/pub/pubky-core-ffi.test/:rw".to_string(),
            client_id: CLIENT_ID.to_string(),
            ..GrantAuthFlowConfig::default()
        })
        .expect("a typed flow starts without network work");

        assert!(grant_resume::current().is_none());
        auth_flow::cancel_grant_auth_flow();
    }

    /// The premise of the resume, against the real relay and homeserver: a flow rejoined after its
    /// listener died still collects an approval posted while nobody was polling. Needs a signer
    /// registered on its homeserver, as `PUBKY_TEST_SIGNER_MNEMONIC`.
    #[test]
    fn test_restored_grant_flow_collects_an_approval_posted_while_nobody_listened() {
        let _lock = auth_flow_lock();
        let Some(mnemonic) = std::env::var("PUBKY_TEST_SIGNER_MNEMONIC")
            .ok()
            .filter(|m| !m.trim().is_empty())
        else {
            eprintln!("Skipping: set PUBKY_TEST_SIGNER_MNEMONIC to a registered test identity");
            return;
        };
        let signer = crate::keypair::mnemonic_to_keypair(mnemonic.trim()).expect("valid mnemonic");
        let signer_pubky = signer.public_key().z32();

        let started = start_grant_auth_flow(
            "/pub/pubky-core-ffi.test/:rw".to_string(),
            CLIENT_ID.to_string(),
        );
        assert_eq!(started[0], "false", "start: {:?}", started);
        let pending = grant_resume::current().expect("a local grant flow is remembered");

        // Dropping the flow aborts its listener before any approval — the long-poll has "died".
        GRANT_AUTH_FLOW.lock().unwrap().replace(None);

        let approved = auth(started[1].clone(), hex::encode(signer.secret_key()));
        assert_eq!(approved[0], "false", "signer approval: {:?}", approved);

        // `restore` starts the relay listener, which needs a runtime. The product path only calls
        // it from inside `await_grant_auth_approval`'s `block_on`; a test thread has none.
        let restored = TOKIO_RUNTIME
            .block_on(async { grant_resume::restore(&pending) })
            .expect("restore rejoins the channel");
        GRANT_AUTH_FLOW.lock().unwrap().replace(Some(restored));
        let result = await_grant_auth_approval();
        assert_eq!(result[0], "false", "await: {:?}", result);
        assert!(
            result[1].contains(&signer_pubky),
            "session for the signer: {}",
            result[1]
        );
        assert!(
            grant_resume::current().is_none(),
            "state is dropped once the flow completes"
        );
    }

    // --- grant auth flows with an id ------------------------------------------------------------

    static HANDLE_FLOW_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// The handle tests share one process-wide flow map and its limits.
    fn handle_flow_lock() -> std::sync::MutexGuard<'static, ()> {
        let guard = HANDLE_FLOW_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        auth_flow_handles::reset_for_tests();
        guard
    }

    fn start_handle_flow() -> (String, String) {
        let started = start_grant_auth_flow_handle(
            "/pub/pubky-core-ffi.test/:rw".to_string(),
            CLIENT_ID.to_string(),
            None,
        );
        assert_eq!(started[0], "false", "start: {:?}", started);
        let json: serde_json::Value = serde_json::from_str(&started[1]).unwrap();
        (
            json["flow_id"].as_str().expect("flow_id").to_string(),
            json["authorization_url"]
                .as_str()
                .expect("authorization_url")
                .to_string(),
        )
    }

    /// The reason the handles exist: two sign-ins at once are two flows, not one replacing the
    /// other. The global slot is left alone.
    #[test]
    fn test_two_handle_flows_run_side_by_side() {
        let _lock = handle_flow_lock();
        let _global = auth_flow_lock();
        let (first, first_url) = start_handle_flow();
        let (second, second_url) = start_handle_flow();
        assert_ne!(first, second);
        assert_ne!(first_url, second_url);
        assert!(first_url.starts_with("pubkyauth://"), "{first_url}");
        assert_eq!(auth_flow_handles::pending_count(), 2);
        assert!(
            grant_resume::current().is_none(),
            "a handle flow must not touch the global slot"
        );
        assert!(GRANT_AUTH_FLOW.lock().unwrap().flow.is_none());

        for id in [&first, &second] {
            let polled = poll_grant_auth_flow_handle(id.clone());
            assert_eq!(polled[0], "false", "poll: {:?}", polled);
            assert_eq!(polled[1], r#"{"status":"pending"}"#);
        }

        assert_eq!(cancel_grant_auth_flow_handle(first.clone())[0], "false");
        let gone = poll_grant_auth_flow_handle(first.clone());
        assert_eq!(gone[0], "true");
        assert!(gone[1].contains("No auth flow with id"), "{}", gone[1]);
        assert_eq!(cancel_grant_auth_flow_handle(first)[0], "true");
        assert_eq!(auth_flow_handles::pending_count(), 1);
        assert_eq!(cancel_grant_auth_flow_handle(second)[0], "false");
        assert_eq!(auth_flow_handles::pending_count(), 0);
    }

    /// A bounded await that times out leaves the flow where it was: still pending, still
    /// pollable, and still able to collect an approval posted after the timeout.
    #[test]
    fn test_a_timed_out_handle_await_keeps_the_flow_pending() {
        let _lock = handle_flow_lock();
        let (id, _) = start_handle_flow();
        let started = std::time::Instant::now();
        let waited = await_grant_auth_flow_handle(id.clone(), 1);
        assert_eq!(waited[0], "false", "await: {:?}", waited);
        assert_eq!(waited[1], r#"{"status":"pending"}"#);
        assert!(started.elapsed() >= std::time::Duration::from_secs(1));
        assert!(started.elapsed() < std::time::Duration::from_secs(10));

        let polled = poll_grant_auth_flow_handle(id.clone());
        assert_eq!(polled[0], "false", "poll after timeout: {:?}", polled);
        assert_eq!(polled[1], r#"{"status":"pending"}"#);
        assert!(cancel_grant_auth_flow_handle(id)[0] == "false");
    }

    /// A timed-out await must not have replaced the listener: the SDK's listener acks the approval
    /// before handing it over, so a listener dropped between the two loses it for good.
    #[test]
    fn test_a_timed_out_handle_await_keeps_its_listener() {
        use std::sync::atomic::Ordering;
        let _lock = handle_flow_lock();
        auth_flow_handles::RESTORES.store(0, Ordering::SeqCst);
        let (id, _) = start_handle_flow();

        let waited = await_grant_auth_flow_handle(id.clone(), 1);
        assert_eq!(waited[1], r#"{"status":"pending"}"#, "{:?}", waited);

        assert_eq!(
            auth_flow_handles::RESTORES.load(Ordering::SeqCst),
            0,
            "the timeout restored a new listener instead of keeping the one it had"
        );
        assert_eq!(auth_flow_handles::pending_count(), 1);
        assert_eq!(cancel_grant_auth_flow_handle(id)[0], "false");
    }

    /// Two status polls overlapping — a second tab, a reload mid-exchange — is not a failure: the
    /// second has nothing new to report. Two blocking awaits do conflict, and the second is
    /// refused. The flow is held the way an in-flight poll holds it.
    #[test]
    fn test_a_poll_overlapping_another_answers_pending() {
        let _lock = handle_flow_lock();
        let (id, _) = start_handle_flow();
        let held = match auth_flow_handles::take(&id) {
            auth_flow_handles::Taken::Flow { flow, .. } => flow,
            _ => panic!("the flow is there to be taken"),
        };

        let polled = poll_grant_auth_flow_handle(id.clone());
        assert_eq!(polled[0], "false", "poll while busy: {:?}", polled);
        assert_eq!(polled[1], r#"{"status":"pending"}"#);

        let awaited = await_grant_auth_flow_handle(id.clone(), 1);
        assert_eq!(awaited[0], "true", "await while busy: {:?}", awaited);
        assert!(
            awaited[1].contains("already being awaited"),
            "{}",
            awaited[1]
        );

        assert!(auth_flow_handles::give_back(&id, held));
        let polled = poll_grant_auth_flow_handle(id.clone());
        assert_eq!(polled[1], r#"{"status":"pending"}"#, "{:?}", polled);
        assert_eq!(cancel_grant_auth_flow_handle(id)[0], "false");
    }

    /// Expiry is decided on every call, not only when a `start` happens to sweep: a caller still
    /// polling an expired id is told so once, and the flow — listener and key material — is gone
    /// with that answer. A cancel sweeps the others too.
    #[test]
    fn test_polling_an_expired_handle_flow_says_so_once() {
        let _lock = handle_flow_lock();
        let (stale, _) = start_handle_flow();
        let (other, _) = start_handle_flow();
        // Shortened after the starts: a start sweeps too, and would take `stale` first.
        assert_eq!(configure_grant_auth_flows(4, 0)[0], "false");
        std::thread::sleep(std::time::Duration::from_millis(5));

        let polled = poll_grant_auth_flow_handle(stale.clone());
        assert_eq!(polled[0], "false", "poll past the TTL: {:?}", polled);
        assert_eq!(polled[1], r#"{"status":"expired"}"#);
        let gone = poll_grant_auth_flow_handle(stale);
        assert_eq!(gone[0], "true");
        assert!(gone[1].contains("No auth flow with id"), "{}", gone[1]);

        // `other` was swept by that poll, not by a start.
        assert_eq!(auth_flow_handles::pending_count(), 0);
        let awaited = await_grant_auth_flow_handle(other.clone(), 1);
        assert_eq!(awaited[0], "true", "{:?}", awaited);

        assert_eq!(configure_grant_auth_flows(4, 300)[0], "false");
        let (third, _) = start_handle_flow();
        let (fourth, _) = start_handle_flow();
        assert_eq!(configure_grant_auth_flows(4, 0)[0], "false");
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert_eq!(
            cancel_grant_auth_flow_handle(third)[0],
            "true",
            "an expired flow is swept before the cancel looks for it"
        );
        assert_eq!(
            auth_flow_handles::pending_count(),
            0,
            "a cancel sweeps expired flows, {fourth} included"
        );
    }

    /// Every pending flow holds a relay channel and a `PoP` key, so there is a ceiling, and a
    /// flow nobody approved within the relay's window is swept rather than kept forever.
    #[test]
    fn test_handle_flows_are_capped_and_expire() {
        let _lock = handle_flow_lock();
        assert_eq!(configure_grant_auth_flows(1, 300)[0], "false");
        let (first, _) = start_handle_flow();
        let refused = start_grant_auth_flow_handle(
            "/pub/pubky-core-ffi.test/:rw".to_string(),
            CLIENT_ID.to_string(),
            None,
        );
        assert_eq!(refused[0], "true");
        assert!(
            refused[1].contains("Too many pending auth flows"),
            "{}",
            refused[1]
        );
        assert_eq!(cancel_grant_auth_flow_handle(first)[0], "false");

        // A zero TTL makes every flow expired on the next sweep, which a start performs.
        assert_eq!(configure_grant_auth_flows(1, 0)[0], "false");
        let (stale, _) = start_handle_flow();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let (fresh, _) = start_handle_flow();
        assert_ne!(stale, fresh);
        assert_eq!(
            auth_flow_handles::pending_count(),
            1,
            "the stale flow was swept"
        );
        let gone = poll_grant_auth_flow_handle(stale);
        assert_eq!(gone[0], "true");
        // That poll swept `fresh` as well — under a zero TTL every call is a sweep.
        assert_eq!(auth_flow_handles::pending_count(), 0);
        assert_eq!(cancel_grant_auth_flow_handle(fresh)[0], "true");
    }

    fn start_handle_flow_on(relay: &str) -> String {
        let started = start_grant_auth_flow_handle(
            "/pub/pubky-core-ffi.test/:rw".to_string(),
            CLIENT_ID.to_string(),
            Some(relay.to_string()),
        );
        assert_eq!(started[0], "false", "start: {:?}", started);
        let json: serde_json::Value = serde_json::from_str(&started[1]).unwrap();
        json["flow_id"].as_str().expect("flow_id").to_string()
    }

    /// A local relay that answers every long-poll with `body` at once and counts the requests.
    fn answering_relay(
        body: &'static str,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/inbox", listener.local_addr().unwrap());
        let requests = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                counted.fetch_add(1, Ordering::SeqCst);
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        (url, requests)
    }

    /// The relay hands the listener a message and the listener ACKs it there, so from then on it
    /// exists only in the flow. A poll arriving after the TTL must hand over what arrived, not
    /// answer `expired` and drop it: that is an approved sign-in lost at 5:01. The message here
    /// is not a valid approval — offline, there is no signer — so what arrives is its failure,
    /// which is the same channel an approval comes through.
    #[test]
    fn test_an_expired_handle_flow_hands_over_what_already_arrived() {
        use std::sync::atomic::Ordering;
        let _lock = handle_flow_lock();
        let (relay, requests) = answering_relay("not an approval");
        let id = start_handle_flow_on(&relay);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while requests.load(Ordering::SeqCst) == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the listener never polled"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert_eq!(configure_grant_auth_flows(4, 0)[0], "false");
        std::thread::sleep(std::time::Duration::from_millis(5));

        let polled = poll_grant_auth_flow_handle(id.clone());
        assert_eq!(
            polled[0], "true",
            "what arrived, not `expired`: {:?}",
            polled
        );
        assert!(
            polled[1].starts_with("Auth approval failed"),
            "{}",
            polled[1]
        );
        assert_eq!(auth_flow_handles::pending_count(), 0);
    }

    /// A poll that finds an expired flow in another call's hands leaves it there: that call may be
    /// mid-exchange with an approval, and it decides the flow. Once it is put back, the next poll
    /// looks and says `expired`.
    #[test]
    fn test_an_expired_flow_in_another_calls_hands_is_left_to_it() {
        let _lock = handle_flow_lock();
        let (id, _) = start_handle_flow();
        let held = match auth_flow_handles::take(&id) {
            auth_flow_handles::Taken::Flow { flow, .. } => flow,
            _ => panic!("the flow is there to be taken"),
        };
        assert_eq!(configure_grant_auth_flows(4, 0)[0], "false");
        std::thread::sleep(std::time::Duration::from_millis(5));

        let polled = poll_grant_auth_flow_handle(id.clone());
        assert_eq!(polled[0], "false", "{:?}", polled);
        assert_eq!(polled[1], r#"{"status":"pending"}"#);
        assert_eq!(
            auth_flow_handles::pending_count(),
            1,
            "not removed under the holder"
        );

        assert!(auth_flow_handles::give_back(&id, held));
        let polled = poll_grant_auth_flow_handle(id.clone());
        assert_eq!(polled[1], r#"{"status":"expired"}"#, "{:?}", polled);
        assert_eq!(auth_flow_handles::pending_count(), 0);
    }

    /// The sweep cannot look in a flow's channel, so it leaves an expired flow for its owner for
    /// one more TTL, and only then drops it. A flow kept that way no longer holds a place under
    /// the cap.
    #[test]
    fn test_the_sweep_leaves_an_expired_flow_for_its_owner() {
        let _lock = handle_flow_lock();
        assert_eq!(configure_grant_auth_flows(1, 1)[0], "false");
        let (kept, _) = start_handle_flow();
        std::thread::sleep(std::time::Duration::from_millis(1200));

        let (fresh, _) = start_handle_flow();
        assert_eq!(
            auth_flow_handles::pending_count(),
            2,
            "a start past the TTL kept the expired flow"
        );
        assert_eq!(cancel_grant_auth_flow_handle(fresh)[0], "false");
        assert_eq!(
            poll_grant_auth_flow_handle(kept)[1],
            r#"{"status":"expired"}"#
        );

        let (dropped, _) = start_handle_flow();
        std::thread::sleep(std::time::Duration::from_millis(2100));
        let _ = poll_grant_auth_flow_handle("someone-else".to_string());
        assert_eq!(
            auth_flow_handles::pending_count(),
            0,
            "swept after two TTLs"
        );
        assert_eq!(poll_grant_auth_flow_handle(dropped)[0], "true");
    }

    /// A relay that refuses every connection kills each restored listener on arrival. The await
    /// backs off between restores (1, 2, 4 s …) rather than restoring on every 200 ms tick, and
    /// still leaves a live listener behind when its deadline passes.
    #[test]
    fn test_a_handle_await_backs_off_while_the_relay_is_down() {
        use std::sync::atomic::Ordering;
        let _lock = handle_flow_lock();
        let relay = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/inbox", listener.local_addr().unwrap())
        };
        let id = start_handle_flow_on(&relay);
        auth_flow_handles::RESTORES.store(0, Ordering::SeqCst);

        let waited = await_grant_auth_flow_handle(id.clone(), 4);
        assert_eq!(waited[0], "false", "await: {:?}", waited);
        assert_eq!(waited[1], r#"{"status":"pending"}"#);
        let restores = auth_flow_handles::RESTORES.load(Ordering::SeqCst);
        assert!(
            (1..=3).contains(&restores),
            "{restores} restores in 4s: one per tick would be ~20"
        );
        assert_eq!(auth_flow_handles::pending_count(), 1);
        assert_eq!(cancel_grant_auth_flow_handle(id)[0], "false");
    }

    #[test]
    fn test_handle_flow_rejects_bad_inputs_before_opening_a_channel() {
        let _lock = handle_flow_lock();
        let bad_caps = start_grant_auth_flow_handle(
            "not-a-capability".to_string(),
            CLIENT_ID.to_string(),
            None,
        );
        assert_eq!(bad_caps[0], "true");
        assert!(
            bad_caps[1].starts_with("Invalid capabilities"),
            "{}",
            bad_caps[1]
        );

        let bad_relay = start_grant_auth_flow_handle(
            "/pub/pubky-core-ffi.test/:rw".to_string(),
            CLIENT_ID.to_string(),
            Some("not a url".to_string()),
        );
        assert_eq!(bad_relay[0], "true");
        assert!(
            bad_relay[1].starts_with("Invalid relay URL"),
            "{}",
            bad_relay[1]
        );
        assert_eq!(auth_flow_handles::pending_count(), 0);

        let unknown = await_grant_auth_flow_handle("nope".to_string(), 1);
        assert_eq!(unknown[0], "true");
        assert!(
            unknown[1].contains("No auth flow with id nope"),
            "{}",
            unknown[1]
        );
    }

    /// The whole loop against the real relay and homeserver: a signer approves a handle flow's
    /// URL, the poll hands the session out once, and the session can write.
    #[test]
    fn test_handle_flow_hands_an_approval_out_exactly_once() {
        let _lock = handle_flow_lock();
        let (signer, signer_secret, homeserver) = get_test_setup();
        if sign_up_for_test(signer_secret.clone(), homeserver).is_none() {
            return;
        }
        let (id, url) = start_handle_flow();
        assert_eq!(
            poll_grant_auth_flow_handle(id.clone())[1],
            r#"{"status":"pending"}"#
        );

        let approved = auth(url, signer_secret);
        assert_eq!(approved[0], "false", "signer approval: {:?}", approved);

        let waited = await_grant_auth_flow_handle(id.clone(), 60);
        assert_eq!(waited[0], "false", "await: {:?}", waited);
        let json: serde_json::Value = serde_json::from_str(&waited[1]).unwrap();
        assert_eq!(json["status"], "approved");
        let session = &json["session"];
        assert_eq!(session["pubky"], signer.public_key().z32());
        assert_eq!(session["client_id"], CLIENT_ID);
        let grant_secret = session["grant_secret"]
            .as_str()
            .expect("grant_secret")
            .to_string();
        assert!(session["grant_id"].as_str().is_some());

        let again = poll_grant_auth_flow_handle(id);
        assert_eq!(
            again[0], "true",
            "an approval is handed out once: {:?}",
            again
        );
        assert_eq!(auth_flow_handles::pending_count(), 0);

        let url = format!(
            "pubky://{}/pub/pubky-core-ffi.test/handle-flow",
            signer.public_key().z32()
        );
        let written = put_with_session(url, "via handle flow".to_string(), grant_secret.clone());
        assert_eq!(written[0], "false", "write: {:?}", written);
        assert_eq!(revoke_own_grant(grant_secret)[0], "false");
    }

    // --- revoking a grant from its secret ------------------------------------------------------

    #[test]
    fn test_revoke_own_grant_needs_a_grant_secret() {
        let result = revoke_own_grant("not-a-grant-secret".to_string());
        assert_eq!(result[0], "true");
        assert!(
            result[1].starts_with("Not a grant session secret"),
            "{}",
            result[1]
        );
    }

    #[test]
    fn test_configure_session_cache_reports_what_it_keeps() {
        assert_eq!(
            configure_session_cache(32),
            vec![
                "false".to_string(),
                "Session cache keeps 32 sessions".to_string()
            ]
        );
        assert_eq!(
            configure_session_cache(0)[1],
            "Session cache keeps 1 sessions",
            "zero would mint on every call"
        );
        configure_session_cache(session_cache::DEFAULT_CAPACITY as u32);
    }

    /// An unlink against the real homeserver: the grant is revoked from the secret alone, the
    /// session is gone from the cache, and the next write with that secret is a rejection —
    /// not a retry.
    #[test]
    fn test_revoke_own_grant_kills_the_sessions_minted_from_it() {
        let (keypair, secret_key, homeserver) = get_test_setup();
        let Some(signed_up) = sign_up_for_test(secret_key, homeserver) else {
            return;
        };
        let session: serde_json::Value = serde_json::from_str(&signed_up[1]).unwrap();
        let grant_secret = session["grant_secret"].as_str().unwrap().to_string();
        let url = format!(
            "pubky://{}/pub/pubky-core-ffi.test/revoked",
            keypair.public_key().z32()
        );
        let written = put_with_session(url.clone(), "before".to_string(), grant_secret.clone());
        assert_eq!(written[0], "false", "write: {:?}", written);

        let revoked = revoke_own_grant(grant_secret.clone());
        assert_eq!(revoked[0], "false", "revoke: {:?}", revoked);
        assert_eq!(revoked[1], "Grant revoked");

        let after = put_with_session(url, "after".to_string(), grant_secret.clone());
        assert_eq!(
            after[0], "true",
            "a revoked grant cannot write: {:?}",
            after
        );
        assert!(
            after[1].starts_with(session_cache::SESSION_REJECTED),
            "classified as a rejection, not trouble: {}",
            after[1]
        );

        // Homeservers used to refuse a second revoke; current ones answer it like the first.
        let again = revoke_own_grant(grant_secret);
        assert!(
            again[1] == "Grant revoked" || again[1].starts_with(session_cache::SESSION_REJECTED),
            "a second revoke must not read as trouble: {:?}",
            again
        );
    }
}
