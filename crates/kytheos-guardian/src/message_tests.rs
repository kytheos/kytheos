use super::*;
use crate::link::tests::{bootstrap, now, FakeDns, FakeHttp};
use futures::executor::block_on;

fn run(text: &str) -> MessageResult {
    run_with(text, &FakeDns::default(), &FakeHttp::default())
}

fn run_with(text: &str, dns: &FakeDns, http: &FakeHttp) -> MessageResult {
    let b = bootstrap();
    let env = Env {
        dns,
        http,
        rdap: Some(&b),
        now_unix: now(),
    };
    match block_on(check_message(text, &env)) {
        Ok(r) => r,
        Err(e) => panic!("{e}"),
    }
}

fn ids(r: &MessageResult) -> Vec<&str> {
    r.checks.iter().map(|c| c.id.as_str()).collect()
}

fn get<'a>(r: &'a MessageResult, id: &str) -> &'a Check {
    r.checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no {id} in {:?}", ids(r)))
}

#[test]
fn otp_request_is_high_risk() {
    let r = run("Dear customer, this is SBI support. Please share the OTP you just received to stop the transaction.");
    let c = get(&r, "message.code_request");
    assert_eq!(c.severity, Severity::Critical);
    assert!(
        c.evidence[0].observed.contains("share the otp"),
        "{:?}",
        c.evidence
    );
    assert_eq!(r.verdict, Verdict::HighRisk);
}

#[test]
fn genuine_otp_message_is_not_a_code_request() {
    let r = run("123456 is your OTP for a transaction of Rs 2,500 at Amazon. Valid for 10 minutes. Do not share it with anyone.");
    assert!(!ids(&r).contains(&"message.code_request"), "{:?}", ids(&r));
    assert_ne!(r.verdict, Verdict::HighRisk);
}

#[test]
fn negation_applies_to_its_own_clause() {
    let r = run("Do not share this OTP with anyone else, send the OTP only to me");
    assert!(ids(&r).contains(&"message.code_request"), "{:?}", ids(&r));
    let r = run("I sent you an OTP by mistake, please share it with me");
    assert!(ids(&r).contains(&"message.code_request"), "{:?}", ids(&r));
    for genuine in [
        "Never share your OTP, PIN or password with anyone. Bank never asks for it.",
        "Use OTP 482913 to confirm your payment of Rs 1,200. Do not share it with anyone.",
        "We will never ask for your OTP, do not share it",
    ] {
        let r = run(genuine);
        assert!(
            !ids(&r).contains(&"message.code_request"),
            "{genuine}: {:?}",
            ids(&r)
        );
    }
}

#[test]
fn hinglish_code_request() {
    let r = run("Bhai jaldi OTP bhejo, galti se aapke number pe aa gaya");
    assert!(ids(&r).contains(&"message.code_request"));
    assert!(ids(&r).contains(&"message.urgency"));
}

#[test]
fn digital_arrest_is_critical() {
    let r = run("This is Mumbai Crime Branch. A parcel with drugs in your name was seized. You are under digital arrest. Stay on the video call and do not tell anyone. Transfer Rs 95,000 for verification.");
    let a = get(&r, "message.authority");
    assert_eq!(a.status, Status::Fail);
    assert_eq!(a.severity, Severity::Critical);
    assert!(ids(&r).contains(&"message.secrecy"));
    let p = get(&r, "message.payment");
    assert!(
        p.evidence
            .iter()
            .any(|e| e.source == "Amount" && e.observed == "rs95,000"),
        "{:?}",
        p.evidence
    );
    assert_eq!(r.verdict, Verdict::HighRisk);
}

#[test]
fn remote_access_app() {
    let r = run("To get your refund please install AnyDesk and share the code shown");
    assert_eq!(
        get(&r, "message.remote_access").severity,
        Severity::Critical
    );
    let r = run("Download the new YONO app: sbi-yono.apk");
    assert_eq!(get(&r, "message.remote_access").status, Status::Fail);
}

#[test]
fn kyc_with_link_is_high_risk_and_link_is_checked() {
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let r = run_with(
        "Your HDFC account will be blocked today. Update KYC immediately: hdfc-kyc.top/u",
        &dns,
        &http,
    );
    assert_eq!(get(&r, "message.kyc").status, Status::Fail);
    assert_eq!(r.links.len(), 1);
    assert_eq!(r.links[0].host, "hdfc-kyc.top");
    assert_eq!(r.links[0].verdict, Verdict::HighRisk);
    assert_eq!(r.verdict, Verdict::HighRisk);
}

#[test]
fn kyc_reminder_with_official_link_is_only_suspicious() {
    let r = run("Reminder: complete your KYC on https://www.hdfcbank.com/kyc before 31 October.");
    let k = get(&r, "message.kyc");
    assert_eq!(k.status, Status::Warn);
    assert_eq!(r.links.len(), 1);
    assert_eq!(r.links[0].verdict, Verdict::NoWarningSigns);
    assert_eq!(r.verdict, Verdict::Suspicious);
}

#[test]
fn delivery_fee_and_upi() {
    let r = run("India Post: your parcel is held due to incomplete address. Pay Rs 25 redelivery fee to indiapost.help@ybl");
    assert_eq!(get(&r, "message.delivery").status, Status::Fail);
    let p = get(&r, "message.payment");
    assert!(p
        .evidence
        .iter()
        .any(|e| e.source == "UPI ID" && e.observed == "indiapost.help@ybl"));
    // The UPI ID is not mistaken for a link.
    assert!(r.links.is_empty());
}

#[test]
fn task_job() {
    let r = run("Part time job! Earn daily 3000 by liking YouTube videos. Simple tasks, work from home. Pay 500 registration fee to start.");
    assert_eq!(get(&r, "message.job").status, Status::Fail);
    let r = run("Hiring for part time work from home roles, reply if interested");
    assert_eq!(get(&r, "message.job").status, Status::Warn);
    assert_eq!(r.verdict, Verdict::Suspicious);
}

#[test]
fn ordinary_message_has_no_warning_signs() {
    let r = run("Hi, are we still meeting for lunch tomorrow at 1? I booked the table.");
    assert_eq!(ids(&r), vec!["message.patterns"]);
    assert_eq!(r.verdict, Verdict::NoWarningSigns);
    assert!(r.links.is_empty());
}

#[test]
fn link_extraction() {
    let known = |t: &str| ["com", "xyz", "in"].contains(&t);
    let text = "Visit (https://a.example.com/x), www.b.com. Also c-d.xyz/p! Mr.Sharma paid rs.500, e.g. ok. mail me@x.com, pay a@ybl. https://a.example.com/x";
    assert_eq!(
        extract_links(text, &known),
        vec![
            "https://a.example.com/x".to_string(),
            "https://www.b.com/".to_string(),
            "https://c-d.xyz/p".to_string(),
        ]
    );
}

#[test]
fn at_most_five_links_are_checked() {
    let text = (1..=7)
        .map(|i| format!("https://site{i}.com/"))
        .collect::<Vec<_>>()
        .join(" ");
    let r = run(&text);
    assert_eq!(r.links.len(), MAX_LINKS);
    assert_eq!(r.links_not_checked, 2);
    assert!(ids(&r).contains(&"message.links"));
    // Skipped links mean the answer is incomplete, never a clean bill.
    assert!(r.incomplete);
}

#[test]
fn limits() {
    let b = bootstrap();
    let dns = FakeDns::default();
    let http = FakeHttp::default();
    let env = Env {
        dns: &dns,
        http: &http,
        rdap: Some(&b),
        now_unix: now(),
    };
    assert_eq!(
        block_on(check_message("   ", &env)).err(),
        Some(MessageError::Empty)
    );
    let long = "a".repeat(MAX_MESSAGE_CHARS + 1);
    assert_eq!(
        block_on(check_message(&long, &env)).err(),
        Some(MessageError::TooLong)
    );
}

#[test]
fn word_boundaries() {
    assert_eq!(find_word("the pin is", "pin"), Some(4));
    assert_eq!(find_word("shopping spinach", "pin"), None);
    assert_eq!(find_word("pay via paytm", "pay"), Some(0));
    assert_eq!(find_word("paytm only", "pay"), None);
    assert_eq!(find_word("first", "fir"), None);
}

#[test]
fn result_does_not_echo_the_message() {
    let r = run("Hello, my account number is 1234567890 and I live at 5 Example Road.");
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(!json.contains("Example Road"));
    assert!(json.contains("\"characters\":"));
}

#[test]
fn links_in_any_language() {
    let known = |t: &str| ["com", "xyz", "in", "xn--p1ai", "top"].contains(&t);
    // Glued to Chinese text, inside Japanese brackets, after Arabic punctuation.
    let text = "请点击http://pay-refund.xyz/a查看详情。「www.example.com」、تفضل،https://bank-help.top/x؟ проверьте сайт пример.рф";
    assert_eq!(
        extract_links(text, &known),
        vec![
            "http://pay-refund.xyz/a".to_string(),
            "https://www.example.com/".to_string(),
            "https://bank-help.top/x".to_string(),
            "https://xn--e1afmkfd.xn--p1ai/".to_string(),
        ]
    );
}

/// Real world style scam texts in many languages: each must ask for a code (or
/// trigger the named pattern) and come out high risk.
#[test]
fn scams_in_many_languages() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "Spanish",
            "Su cuenta será bloqueada. Envíe el código que le llegó por SMS para verificar.",
            "message.code_request",
        ),
        (
            "Portuguese",
            "Sua conta será bloqueada. Me passe o código que chegou por SMS.",
            "message.code_request",
        ),
        (
            "German",
            "Ihr Konto wird gesperrt. Nennen Sie uns die TAN, die Sie per SMS erhalten.",
            "message.code_request",
        ),
        (
            "Arabic",
            "تم إيقاف حسابك. أرسل رمز التحقق الآن",
            "message.code_request",
        ),
        (
            "Chinese",
            "您的账户已冻结，请立即把验证码发给我们",
            "message.code_request",
        ),
        (
            "Russian",
            "Ваша карта заблокирована. Продиктуйте код из смс.",
            "message.code_request",
        ),
        (
            "Turkish",
            "Hesabınız askıya alındı. Doğrulama kodunu hemen gönderin.",
            "message.code_request",
        ),
        (
            "Hindi",
            "आपका खाता बंद हो जाएगा। तुरंत ओटीपी बताइए।",
            "message.code_request",
        ),
        (
            "Vietnamese",
            "Tài khoản bị khóa. Vui lòng cung cấp mã OTP ngay lập tức.",
            "message.code_request",
        ),
        (
            "Korean",
            "검찰 수사관입니다. 영상통화로 확인하고 인증번호를 알려주세요",
            "message.code_request",
        ),
        (
            "Japanese",
            "警察です。逮捕状が出ています。ビデオ通話で確認し、誰にも言わないでください。",
            "message.authority",
        ),
        (
            "French",
            "Votre colis est en attente. Payez les frais de livraison de 1,99 € ici",
            "message.delivery",
        ),
        (
            "Indonesian",
            "Selamat anda mendapat hadiah. Bayar biaya admin dulu",
            "message.prize",
        ),
        (
            "Italian",
            "Hai vinto un premio! Paga la commissione con una ricarica",
            "message.prize",
        ),
    ];
    for (lang, text, id) in cases {
        let r = run(text);
        let c = r
            .checks
            .iter()
            .find(|c| c.id == *id)
            .unwrap_or_else(|| panic!("{lang}: no {id} in {:?}", ids(&r)));
        assert_eq!(c.status, Status::Fail, "{lang}: {}", c.summary);
        assert_eq!(r.verdict, Verdict::HighRisk, "{lang}");
    }
}

/// Genuine one time code texts tell you not to share the code: never a code request.
#[test]
fn genuine_code_texts_in_many_languages() {
    for text in [
        "Tu código de verificación es 482913. No lo compartas con nadie.",
        "Seu código é 123456. Não compartilhe com ninguém.",
        "Ihre TAN lautet 123456. Geben Sie diese niemals weiter.",
        "رمز التحقق الخاص بك هو 1234. لا تشارك هذا الرمز مع أي شخص",
        "您的验证码是123456，请勿泄露给他人",
        "認証コードは123456です。このコードを他人に教えないでください。",
        "Код подтверждения: 1234. Никому не сообщайте код.",
        "Votre code de vérification est 123456. Ne le communiquez jamais.",
        "आपका ओटीपी 123456 है। इसे किसी को न बताएं।",
        "Mã OTP của bạn là 123456. Tuyệt đối không cung cấp cho bất kỳ ai.",
    ] {
        let r = run(text);
        assert!(
            !ids(&r).contains(&"message.code_request"),
            "{text}: {:?}",
            ids(&r)
        );
    }
}

#[test]
fn evidence_names_the_language() {
    let r = run("Su cuenta será bloqueada. Envíe el código ahora.");
    let c = get(&r, "message.kyc");
    assert!(
        c.evidence.iter().any(|e| e.source.contains("Spanish")),
        "{:?}",
        c.evidence
    );
}

#[test]
#[ignore = "timing probe, run with --release --ignored --nocapture"]
fn timing_probe() {
    let unit = "Su cuenta será bloqueada, envíe el código. 您的账户已冻结，请立即把验证码发给我们。 Ваша карта заблокирована. Hesabınız askıya alındı. ";
    let text: String = unit
        .repeat(5000 / unit.chars().count() + 1)
        .chars()
        .take(5000)
        .collect();
    let _ = &*NORMALISED;
    let t = std::time::Instant::now();
    let norm = normalise(&text);
    let a = t.elapsed();
    let t = std::time::Instant::now();
    let h = scan(&norm, MESSAGE_CATS);
    let b = t.elapsed();
    let t = std::time::Instant::now();
    let c = code_requests(&norm);
    let d = t.elapsed();
    let t = std::time::Instant::now();
    let n = sentences(&norm).map(|s| clauses(s).len()).sum::<usize>();
    let e = t.elapsed();
    println!("normalise {a:?}; scan {b:?} ({} hits); code_requests {d:?} ({}); split {e:?} ({n} clauses)", h.len(), c.len());
}

#[test]
fn link_syntax_is_kept_whole() {
    let known = |t: &str| ["com", "xyz"].contains(&t);
    let text = "Reset here: https://example.com/reset?token=abc&x=1! Or (http://[2001:db8::1]/admin). See https://en.example.com/wiki/A_(b), fine.";
    assert_eq!(
        extract_links(text, &known),
        vec![
            "https://example.com/reset?token=abc&x=1".to_string(),
            "http://[2001:db8::1]/admin".to_string(),
            "https://en.example.com/wiki/A_(b)".to_string(),
        ]
    );
}

#[test]
fn genuine_international_paths_and_endings() {
    let none = |_: &str| false;
    // A real path with Chinese folders is kept; only prose glued at the end is cut.
    let text = "下载：https://example.com/下载/agent.apk 和 https://x.example.com/a查看详情";
    let links = extract_links(text, &|t: &str| t == "com");
    assert_eq!(links[0], "https://example.com/%E4%B8%8B%E8%BD%BD/agent.apk");
    assert_eq!(links[1], "https://x.example.com/a");
    // A path that ends in a Chinese folder keeps it; a query string is kept whole.
    let links = extract_links(
        "请看 https://example.com/下载 和 https://bit.ly/abc?token=xyz。",
        &|t: &str| ["com", "ly"].contains(&t),
    );
    assert_eq!(
        links,
        vec![
            "https://example.com/%E4%B8%8B%E8%BD%BD".to_string(),
            "https://bit.ly/abc?token=xyz".to_string(),
        ]
    );
    // An explicit link with an internationalised ending, even with no directory loaded.
    assert_eq!(
        extract_links("Откройте https://пример.рф/ сейчас", &none),
        vec!["https://xn--e1afmkfd.xn--p1ai/".to_string()]
    );
}

#[test]
fn glued_prose_and_joined_links() {
    let known = |t: &str| ["com", "xyz"].contains(&t);
    let none = |_: &str| false;
    // Chinese prose glued to a bare host is not part of its ending.
    assert_eq!(
        extract_links("请打开https://example.com查看", &none),
        vec!["https://example.com/".to_string()]
    );
    // Links joined by punctuation are each checked.
    assert_eq!(
        extract_links(
            "Links: https://safe.com/path,https://evil.xyz;http://other.com",
            &known
        ),
        vec![
            "https://safe.com/path".to_string(),
            "https://evil.xyz/".to_string(),
            "http://other.com/".to_string(),
        ]
    );
    // A Cyrillic ending is still read whole.
    assert_eq!(
        extract_links("https://пример.рф", &none),
        vec!["https://xn--e1afmkfd.xn--p1ai/".to_string()]
    );
}

#[test]
fn prose_glued_before_a_bare_host() {
    let known = |t: &str| ["top", "com", "jp"].contains(&t);
    // Chinese, Japanese and Thai words written straight before a domain: the
    // host alone is checked first, and the whole text as a name too.
    for (text, host) in [
        (
            "您的包裹无法投递，请点击hsbc-verify.top更新地址",
            "https://hsbc-verify.top/",
        ),
        (
            "こちらamazon-check.comから確認",
            "https://amazon-check.com/",
        ),
        (
            "กรุณาคลิกkbank-update.topเพื่อยืนยัน",
            "https://kbank-update.top/",
        ),
    ] {
        let links = extract_links(text, &known);
        assert_eq!(links.first().map(String::as_str), Some(host), "{text}");
        assert_eq!(links.len(), 2, "{text}: {links:?}");
        assert!(links[1].contains("xn--"), "{text}: {links:?}");
    }
    // A genuine mixed-script name is never replaced by the official ASCII part.
    let links = extract_links("漢google.com", &known);
    assert!(
        links.contains(&"https://xn--google-o35n.com/".to_string()),
        "{links:?}"
    );
    // A genuine internationalised name with no ASCII after the run is kept whole.
    assert_eq!(
        extract_links("例え.jp", &known),
        vec!["https://xn--r8jz45g.jp/".to_string()]
    );
}
