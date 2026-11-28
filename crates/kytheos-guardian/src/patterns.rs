//! Scam phrases by language. Phrases are written in their normal spelling;
//! [`normalise`] folds both the message and the phrases (case, accents,
//! Arabic letter variants, compatibility forms) before matching, so
//! `contraseña`, `CONTRASENA` and `contrasena` all match.
//!
//! Adding a language: add one [`Lang`] block. Keep phrases specific to scams
//! (a phrase that appears in ordinary messages makes Guardian warn people for
//! nothing) and prefer whole phrases to single common words.

use std::sync::LazyLock;
use unicode_normalization::char::is_combining_mark;
use unicode_normalization::UnicodeNormalization;
use unicode_script::{Script, UnicodeScript};

/// One language's phrases for each scam pattern.
pub struct Lang {
    pub name: &'static str,
    /// Words take endings (Turkish `kod` becomes `kodunu`, Russian `код` becomes
    /// `кода`), so a phrase only has to match at the start of a word.
    pub stems: bool,
    /// Codes and passwords a scammer asks for.
    pub code_terms: &'static [&'static str],
    /// Verbs that ask someone to hand something over.
    pub request_verbs: &'static [&'static str],
    /// Words that turn a request into a warning ("do not share").
    pub negations: &'static [&'static str],
    pub remote: &'static [&'static str],
    pub screen: &'static [&'static str],
    pub authority: &'static [&'static str],
    pub video: &'static [&'static str],
    pub account: &'static [&'static str],
    pub delivery: &'static [&'static str],
    pub prize: &'static [&'static str],
    pub job: &'static [&'static str],
    pub investment: &'static [&'static str],
    pub payment: &'static [&'static str],
    pub urgency: &'static [&'static str],
    pub secrecy: &'static [&'static str],
}

/// A scam pattern, used to pick a list from each [`Lang`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cat {
    CodeTerms,
    RequestVerbs,
    Negations,
    Remote,
    Screen,
    Authority,
    Video,
    Account,
    Delivery,
    Prize,
    Job,
    Investment,
    Payment,
    Urgency,
    Secrecy,
}

pub const CATS: [Cat; 15] = [
    Cat::CodeTerms,
    Cat::RequestVerbs,
    Cat::Negations,
    Cat::Remote,
    Cat::Screen,
    Cat::Authority,
    Cat::Video,
    Cat::Account,
    Cat::Delivery,
    Cat::Prize,
    Cat::Job,
    Cat::Investment,
    Cat::Payment,
    Cat::Urgency,
    Cat::Secrecy,
];

impl Lang {
    pub fn list(&self, cat: Cat) -> &'static [&'static str] {
        match cat {
            Cat::CodeTerms => self.code_terms,
            Cat::RequestVerbs => self.request_verbs,
            Cat::Negations => self.negations,
            Cat::Remote => self.remote,
            Cat::Screen => self.screen,
            Cat::Authority => self.authority,
            Cat::Video => self.video,
            Cat::Account => self.account,
            Cat::Delivery => self.delivery,
            Cat::Prize => self.prize,
            Cat::Job => self.job,
            Cat::Investment => self.investment,
            Cat::Payment => self.payment,
            Cat::Urgency => self.urgency,
            Cat::Secrecy => self.secrecy,
        }
    }
}

/// Fold text for matching: compatibility forms (fullwidth, ligatures), lower
/// case, accents on Latin, Cyrillic and Greek letters, Arabic short vowels and
/// hamza or madda carriers, Turkish dotless i, curly quotes. Vowel signs in
/// Indic scripts are kept, because they change the word.
pub fn normalise(text: &str) -> String {
    let lowered = text.nfkc().collect::<String>().to_lowercase();
    let mut out = String::with_capacity(lowered.len());
    let mut prev: Option<char> = None;
    for c in lowered.nfd() {
        if is_combining_mark(c) {
            let on_alphabet = prev.is_some_and(|b| {
                matches!(b.script(), Script::Latin | Script::Cyrillic | Script::Greek)
            });
            let arabic_mark = ('\u{064B}'..='\u{065F}').contains(&c) || c == '\u{0670}';
            if on_alphabet || arabic_mark {
                continue;
            }
            out.push(c);
            continue;
        }
        prev = Some(c);
        out.push(match c {
            'ı' => 'i',
            'ٱ' => 'ا',
            'ى' => 'ي',
            'ة' => 'ه',
            '\u{2018}' | '\u{2019}' | '\u{02bc}' => '\'',
            '\u{201c}' | '\u{201d}' => '"',
            '\r' => ' ',
            other => other,
        });
    }
    out.nfc().collect()
}

/// Every phrase, normalised once and kept for the life of the process:
/// `NORMALISED[language][category][phrase]`.
pub static NORMALISED: LazyLock<Vec<Vec<Vec<String>>>> = LazyLock::new(|| {
    LANGS
        .iter()
        .map(|l| {
            CATS.iter()
                .map(|c| l.list(*c).iter().map(|p| normalise(p)).collect())
                .collect()
        })
        .collect()
});

/// The writing system of each normalised phrase (its first letter's script),
/// so a scan can skip phrases whose script does not appear in the message.
pub static PHRASE_SCRIPT: LazyLock<Vec<Vec<Vec<Script>>>> = LazyLock::new(|| {
    NORMALISED
        .iter()
        .map(|lang| {
            lang.iter()
                .map(|list| list.iter().map(|p| main_script(p)).collect())
                .collect()
        })
        .collect()
});

/// The script of the first letter, or `Common` for digits and symbols only.
pub fn main_script(text: &str) -> Script {
    text.chars()
        .map(|c| c.script())
        .find(|s| !matches!(s, Script::Common | Script::Inherited | Script::Unknown))
        .unwrap_or(Script::Common)
}

/// The scripts used in a text (letters only).
pub fn text_scripts(text: &str) -> Vec<Script> {
    let mut out = vec![Script::Common];
    for c in text.chars() {
        if c.is_ascii() {
            if c.is_ascii_alphabetic() && !out.contains(&Script::Latin) {
                out.push(Script::Latin);
            }
            continue;
        }
        let s = c.script();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

pub fn cat_index(cat: Cat) -> usize {
    CATS.iter().position(|c| *c == cat).unwrap_or(0)
}

pub const LANGS: &[Lang] = &[
    Lang {
        name: "English",
        stems: false,
        code_terms: &[
            "otp",
            "one time password",
            "one-time password",
            "verification code",
            "security code",
            "upi pin",
            "mpin",
            "atm pin",
            "pin",
            "cvv",
            "password",
            "passcode",
            "card number",
            "card details",
            "login details",
            "netbanking details",
            "6-digit code",
            "6 digit code",
        ],
        request_verbs: &[
            "share", "send", "tell", "provide", "give", "forward", "reply", "read out",
        ],
        negations: &["do not", "don't", "dont", "never", "not to"],
        remote: &[
            "anydesk",
            "teamviewer",
            "quicksupport",
            "quick support",
            "rustdesk",
            "airdroid",
            "ultraviewer",
            "ammyy",
            "todesk",
            "supremo",
            "apk",
            "apk file",
            "remote access",
        ],
        screen: &[
            "screen share",
            "screen sharing",
            "share your screen",
            "share screen",
        ],
        authority: &[
            "digital arrest",
            "cbi",
            "ncb",
            "narcotics",
            "enforcement directorate",
            "money laundering",
            "arrest warrant",
            "cyber cell",
            "cyber crime branch",
            "cybercrime branch",
            "crime branch",
            "police",
            "customs officer",
            "customs department",
            "illegal parcel",
            "illegal items",
            "drugs",
            "court summons",
            "fir",
            "trai",
            "your number will be disconnected",
            "sim will be blocked",
            "fbi",
            "interpol",
            "tax evasion",
            "warrant for your arrest",
        ],
        video: &[
            "video call",
            "skype",
            "stay on the call",
            "stay on call",
            "do not disconnect",
            "don't disconnect",
        ],
        account: &[
            "kyc",
            "re-kyc",
            "rekyc",
            "pan card",
            "pan number",
            "pan update",
            "update pan",
            "link pan",
            "aadhaar",
            "aadhar",
            "account will be blocked",
            "account has been blocked",
            "account blocked",
            "account will be suspended",
            "account has been suspended",
            "account suspended",
            "account will be closed",
            "account will be deactivated",
            "update your details",
            "verify your account",
            "netbanking will be blocked",
            "card will be blocked",
            "card has been blocked",
            "unusual activity",
            "unusual sign-in",
            "account locked",
        ],
        delivery: &[
            "parcel",
            "package",
            "shipment",
            "courier",
            "delivery failed",
            "failed delivery",
            "unable to deliver",
            "could not be delivered",
            "address is incomplete",
            "incomplete address",
            "update your address",
            "redelivery",
            "re-delivery",
            "held at the warehouse",
            "customs clearance",
        ],
        prize: &[
            "you have won",
            "you've won",
            "you won",
            "winner",
            "lottery",
            "lucky draw",
            "prize",
            "reward points",
            "cashback",
            "refund",
            "claim your",
            "congratulations",
            "kbc",
            "jackpot",
            "free gift",
        ],
        job: &[
            "part time",
            "part-time",
            "work from home",
            "daily income",
            "earn daily",
            "per day",
            "daily salary",
            "like videos",
            "like youtube",
            "subscribe youtube",
            "rate hotels",
            "review hotels",
            "prepaid task",
            "simple task",
            "simple tasks",
            "online job",
            "job offer",
        ],
        investment: &[
            "guaranteed return",
            "guaranteed returns",
            "guaranteed profit",
            "double your money",
            "double money",
            "high returns",
            "daily profit",
            "trading group",
            "stock tips",
            "ipo allotment",
            "crypto",
            "usdt",
            "bitcoin",
            "forex",
            "vip group",
            "investment plan",
        ],
        payment: &[
            "pay",
            "payment",
            "transfer",
            "deposit",
            "send money",
            "fee",
            "fees",
            "processing fee",
            "registration fee",
            "verification fee",
            "service charge",
            "charges",
            "gift card",
            "google play card",
            "itunes card",
            "scan the qr",
            "scan qr",
            "qr code",
            "wire",
        ],
        urgency: &[
            "urgent",
            "urgently",
            "immediately",
            "right now",
            "within 24 hours",
            "within 24 hrs",
            "within 2 hours",
            "within 1 hour",
            "today itself",
            "last warning",
            "final warning",
            "final notice",
            "final reminder",
            "last chance",
            "act now",
            "expires today",
        ],
        secrecy: &[
            "do not tell",
            "don't tell",
            "dont tell",
            "keep this confidential",
            "keep it confidential",
            "keep this secret",
            "keep it secret",
            "do not inform",
            "don't inform",
        ],
    },
    Lang {
        name: "Hindi",
        stems: false,
        code_terms: &["ओटीपी", "पिन", "पासवर्ड", "कोड"],
        request_verbs: &[
            "भेजो",
            "भेजें",
            "भेजिए",
            "बताओ",
            "बताएं",
            "बताइए",
            "शेयर करें",
            "शेयर करो",
            "bhejo",
            "batao",
            "bataye",
            "bataiye",
            "bata do",
            "bhej do",
            "share karo",
            "share kare",
        ],
        negations: &[
            "मत",
            "न करें",
            "कभी नहीं",
            "न बताएं",
            "शेयर न करें",
            "mat",
            "na kare",
            "kabhi nahi",
            "na karein",
            "share na kare",
        ],
        remote: &["रिमोट ऐप", "एनीडेस्क"],
        screen: &["स्क्रीन शेयर"],
        authority: &[
            "पुलिस",
            "सीबीआई",
            "गिरफ्तारी",
            "डिजिटल अरेस्ट",
            "मनी लॉन्ड्रिंग",
            "क्राइम ब्रांच",
        ],
        video: &["वीडियो कॉल"],
        account: &[
            "खाता बंद",
            "केवाईसी",
            "खाता ब्लॉक",
            "khata band",
            "account band",
        ],
        delivery: &["पार्सल", "कूरियर"],
        prize: &["इनाम", "लॉटरी", "बधाई हो", "inaam", "lottery lagi"],
        job: &[
            "घर बैठे",
            "पार्ट टाइम",
            "रोज कमाएं",
            "ghar baithe",
            "roz kamaye",
        ],
        investment: &["पैसा डबल", "गारंटीड रिटर्न", "paisa double"],
        payment: &["भुगतान", "शुल्क", "पैसे भेजें", "paise bhejo"],
        urgency: &["तुरंत", "जल्दी", "turant", "jaldi"],
        secrecy: &[
            "किसी को मत बताना",
            "किसी को न बताएं",
            "kisi ko mat batana",
            "kisi ko mat bataye",
        ],
    },
    Lang {
        name: "Spanish",
        stems: false,
        code_terms: &[
            "código",
            "código de verificación",
            "clave",
            "contraseña",
            "pin",
            "cvv",
            "número de tarjeta",
        ],
        request_verbs: &[
            "envíe",
            "envía",
            "envíame",
            "envíenos",
            "dime",
            "díganos",
            "comparta",
            "comparte",
            "facilite",
            "proporcione",
            "dicte",
            "reenvíe",
        ],
        negations: &[
            "no comparta",
            "no compartas",
            "no envíe",
            "no envíes",
            "no proporcione",
            "no revele",
            "no facilite",
            "nunca",
            "jamás",
        ],
        remote: &["acceso remoto", "control remoto"],
        screen: &["compartir pantalla", "comparta su pantalla"],
        authority: &[
            "policía",
            "guardia civil",
            "fiscalía",
            "orden de arresto",
            "orden de detención",
            "blanqueo de capitales",
            "lavado de dinero",
            "agencia tributaria",
        ],
        video: &["videollamada"],
        account: &[
            "cuenta bloqueada",
            "su cuenta será bloqueada",
            "cuenta suspendida",
            "actualice sus datos",
            "verifique su cuenta",
            "tarjeta bloqueada",
            "actividad inusual",
        ],
        delivery: &[
            "paquete",
            "envío retenido",
            "entrega fallida",
            "dirección incompleta",
            "gastos de envío",
            "aduana",
        ],
        prize: &[
            "ha ganado",
            "has ganado",
            "ganador",
            "premio",
            "lotería",
            "reembolso",
            "felicidades",
        ],
        job: &[
            "trabajo desde casa",
            "ingresos diarios",
            "gana dinero",
            "dar me gusta",
        ],
        investment: &[
            "rentabilidad garantizada",
            "duplica tu dinero",
            "inversión garantizada",
            "ganancias garantizadas",
            "criptomonedas",
        ],
        payment: &[
            "pague",
            "pagar",
            "pago",
            "transferencia",
            "tarifa",
            "comisión",
            "tarjeta regalo",
            "bizum",
        ],
        urgency: &[
            "urgente",
            "inmediatamente",
            "en 24 horas",
            "último aviso",
            "de inmediato",
        ],
        secrecy: &[
            "no se lo diga a nadie",
            "no le diga a nadie",
            "no se lo cuente a nadie",
        ],
    },
    Lang {
        name: "Portuguese",
        stems: false,
        code_terms: &[
            "código",
            "código de verificação",
            "senha",
            "pin",
            "cvv",
            "token",
        ],
        request_verbs: &[
            "envie",
            "me envie",
            "me mande",
            "mande",
            "compartilhe",
            "informe",
            "me passe",
            "passe",
            "repasse",
            "diga",
        ],
        negations: &[
            "não compartilhe",
            "não envie",
            "não informe",
            "não passe",
            "não forneça",
            "nunca",
            "jamais",
        ],
        remote: &["acesso remoto"],
        screen: &["compartilhar tela", "compartilhe sua tela"],
        authority: &[
            "polícia federal",
            "polícia civil",
            "mandado de prisão",
            "receita federal",
            "lavagem de dinheiro",
            "delegado",
        ],
        video: &["videochamada", "chamada de vídeo"],
        account: &[
            "conta bloqueada",
            "sua conta será bloqueada",
            "conta suspensa",
            "atualize seus dados",
            "cartão bloqueado",
            "atividade suspeita",
        ],
        delivery: &[
            "encomenda",
            "entrega pendente",
            "taxa de entrega",
            "endereço incompleto",
            "taxa alfandegária",
            "objeto retido",
        ],
        prize: &["você ganhou", "prêmio", "sorteio", "reembolso", "parabéns"],
        job: &[
            "trabalho em casa",
            "renda extra",
            "ganhe dinheiro",
            "trabalhe em casa",
        ],
        investment: &[
            "lucro garantido",
            "dobre seu dinheiro",
            "investimento garantido",
            "rendimento garantido",
        ],
        payment: &[
            "pague",
            "pagamento",
            "transferência",
            "pix",
            "taxa",
            "boleto",
            "cartão presente",
        ],
        urgency: &["urgente", "imediatamente", "em 24 horas", "último aviso"],
        secrecy: &[
            "não conte a ninguém",
            "não fale para ninguém",
            "mantenha sigilo",
        ],
    },
    Lang {
        name: "French",
        stems: false,
        code_terms: &[
            "code",
            "code de vérification",
            "mot de passe",
            "code confidentiel",
            "cvv",
        ],
        request_verbs: &[
            "envoyez",
            "envoie",
            "envoyez-moi",
            "communiquez",
            "donnez",
            "transmettez",
            "partagez",
            "dictez",
            "indiquez",
        ],
        negations: &[
            "ne partagez",
            "ne communiquez",
            "ne donnez",
            "ne transmettez",
            "ne divulguez",
            "jamais",
        ],
        remote: &["prise de contrôle à distance", "accès à distance"],
        screen: &["partage d'écran", "partager votre écran"],
        authority: &[
            "gendarmerie",
            "police nationale",
            "mandat d'arrêt",
            "blanchiment",
            "procureur",
            "brigade",
        ],
        video: &["appel vidéo"],
        account: &[
            "compte bloqué",
            "compte suspendu",
            "votre compte sera bloqué",
            "mettre à jour vos informations",
            "carte bloquée",
            "activité inhabituelle",
        ],
        delivery: &[
            "colis",
            "livraison",
            "adresse incomplète",
            "frais de livraison",
            "frais de douane",
        ],
        prize: &[
            "vous avez gagné",
            "gagnant",
            "remboursement",
            "loterie",
            "félicitations",
        ],
        job: &[
            "travail à domicile",
            "revenu quotidien",
            "gagner de l'argent",
        ],
        investment: &[
            "rendement garanti",
            "doublez votre argent",
            "investissement garanti",
        ],
        payment: &[
            "payez",
            "paiement",
            "virement",
            "frais",
            "carte cadeau",
            "recharge pcs",
        ],
        urgency: &[
            "urgent",
            "immédiatement",
            "sous 24 heures",
            "dernier avis",
            "dernière relance",
        ],
        secrecy: &["n'en parlez à personne", "ne le dites à personne"],
    },
    Lang {
        name: "German",
        stems: false,
        code_terms: &[
            "code",
            "passwort",
            "kennwort",
            "tan",
            "bestätigungscode",
            "pin",
        ],
        request_verbs: &[
            "senden sie",
            "schicken sie",
            "teilen sie",
            "nennen sie",
            "geben sie",
            "schick mir",
            "sag mir",
            "übermitteln sie",
        ],
        negations: &[
            "niemals",
            "nie",
            "niemandem",
            "nicht weitergeben",
            "geben sie nicht",
            "teilen sie nicht",
            "senden sie nicht",
            "nennen sie nicht",
        ],
        remote: &["fernwartung", "fernzugriff"],
        screen: &["bildschirm teilen", "bildschirmfreigabe"],
        authority: &[
            "polizei",
            "staatsanwaltschaft",
            "haftbefehl",
            "geldwäsche",
            "kriminalpolizei",
        ],
        video: &["videoanruf"],
        account: &[
            "konto gesperrt",
            "konto wird gesperrt",
            "ihre daten aktualisieren",
            "karte gesperrt",
            "verdächtige aktivität",
        ],
        delivery: &[
            "paket",
            "zustellung",
            "sendung",
            "zollgebühr",
            "zustellversuch",
        ],
        prize: &[
            "gewonnen",
            "gewinner",
            "gewinnspiel",
            "rückerstattung",
            "glückwunsch",
        ],
        job: &[
            "von zu hause arbeiten",
            "nebenjob",
            "täglich verdienen",
            "heimarbeit",
        ],
        investment: &[
            "garantierte rendite",
            "verdoppeln sie ihr geld",
            "garantierter gewinn",
        ],
        payment: &[
            "zahlen sie",
            "zahlung",
            "überweisung",
            "gebühr",
            "gutscheinkarte",
            "paysafecard",
        ],
        urgency: &[
            "dringend",
            "sofort",
            "innerhalb von 24 stunden",
            "letzte mahnung",
        ],
        secrecy: &["sagen sie niemandem", "erzählen sie niemandem"],
    },
    Lang {
        name: "Italian",
        stems: false,
        code_terms: &["codice", "codice di verifica", "password", "pin", "cvv"],
        request_verbs: &[
            "invia",
            "inviami",
            "invii",
            "comunica",
            "comunichi",
            "dimmi",
            "condividi",
            "detta",
        ],
        negations: &[
            "non condividere",
            "non comunicare",
            "non inviare",
            "non fornire",
            "mai",
        ],
        remote: &["accesso remoto", "controllo remoto"],
        screen: &["condividere lo schermo", "condivisione schermo"],
        authority: &[
            "polizia",
            "carabinieri",
            "guardia di finanza",
            "mandato di arresto",
            "riciclaggio",
        ],
        video: &["videochiamata"],
        account: &[
            "conto bloccato",
            "carta bloccata",
            "aggiorna i tuoi dati",
            "conto sospeso",
        ],
        delivery: &["pacco", "spedizione", "consegna", "indirizzo incompleto"],
        prize: &[
            "hai vinto",
            "vincitore",
            "premio",
            "rimborso",
            "congratulazioni",
        ],
        job: &["lavoro da casa", "guadagno giornaliero", "guadagna soldi"],
        investment: &[
            "rendimento garantito",
            "raddoppia i tuoi soldi",
            "guadagno garantito",
        ],
        payment: &[
            "pagare",
            "pagamento",
            "bonifico",
            "commissione",
            "ricarica",
            "carta regalo",
        ],
        urgency: &["urgente", "immediatamente", "entro 24 ore", "ultimo avviso"],
        secrecy: &["non dirlo a nessuno", "non dirlo a nessun altro"],
    },
    Lang {
        name: "Arabic",
        stems: false,
        code_terms: &[
            "رمز",
            "الرمز",
            "كلمة المرور",
            "الرقم السري",
            "رمز التحقق",
            "كود",
        ],
        request_verbs: &["أرسل", "ارسل", "ابعث", "شارك", "أعطني", "زودنا", "أخبرني"],
        negations: &[
            "لا تشارك",
            "لا ترسل",
            "لا تعط",
            "لا تخبر",
            "لا تفصح",
            "أبدا",
            "عدم مشاركة",
            "يحظر",
        ],
        remote: &["الوصول عن بعد", "التحكم عن بعد"],
        screen: &["مشاركة الشاشة"],
        authority: &[
            "الشرطة",
            "النيابة",
            "أمر اعتقال",
            "غسيل الأموال",
            "مكافحة الجرائم",
        ],
        video: &["مكالمة فيديو"],
        account: &[
            "تم إيقاف حسابك",
            "حسابك موقوف",
            "تحديث بياناتك",
            "سيتم حظر حسابك",
            "تم تجميد",
        ],
        delivery: &["شحنة", "طرد", "التوصيل", "عنوان غير مكتمل", "رسوم الشحن"],
        prize: &["ربحت", "فزت", "جائزة", "استرداد", "مبروك"],
        job: &["عمل من المنزل", "دخل يومي"],
        investment: &["أرباح مضمونة", "عائد مضمون", "استثمار مضمون"],
        payment: &["ادفع", "دفع", "تحويل", "رسوم"],
        urgency: &["عاجل", "فورا", "خلال 24 ساعة"],
        secrecy: &["لا تخبر أحدا", "لا تخبر أي أحد"],
    },
    Lang {
        name: "Indonesian or Malay",
        stems: true,
        code_terms: &[
            "kode",
            "kode otp",
            "kode verifikasi",
            "kata sandi",
            "kata laluan",
            "pin",
        ],
        request_verbs: &[
            "kirim", "kirimkan", "berikan", "bagikan", "sebutkan", "beritahu", "hantar",
        ],
        negations: &[
            "jangan",
            "jgn",
            "tidak boleh",
            "tak pernah",
            "tidak pernah",
            "usah",
        ],
        remote: &["akses jarak jauh"],
        screen: &["berbagi layar", "share layar"],
        authority: &[
            "polisi",
            "kejaksaan",
            "surat penangkapan",
            "pencucian uang",
            "pengubahan wang haram",
        ],
        video: &["panggilan video"],
        account: &[
            "akun anda diblokir",
            "akun diblokir",
            "perbarui data",
            "verifikasi akun",
            "akaun disekat",
        ],
        delivery: &[
            "paket",
            "pengiriman",
            "alamat tidak lengkap",
            "bea cukai",
            "bungkusan",
        ],
        prize: &[
            "selamat anda",
            "hadiah",
            "pemenang",
            "undian",
            "pengembalian dana",
        ],
        job: &[
            "kerja dari rumah",
            "kerja paruh waktu",
            "penghasilan harian",
            "kerja sambilan",
        ],
        investment: &["keuntungan pasti", "pasti untung", "profit harian"],
        payment: &["bayar", "transfer", "biaya", "pembayaran"],
        urgency: &["segera", "mendesak", "dalam 24 jam"],
        secrecy: &["jangan beri tahu siapa pun", "jangan beritahu sesiapa"],
    },
    Lang {
        name: "Chinese",
        stems: false,
        code_terms: &["验证码", "密码", "动态码", "驗證碼", "密碼"],
        request_verbs: &["发给", "告诉", "提供", "发送", "報給", "告訴"],
        negations: &["不要", "切勿", "请勿", "勿", "不会", "請勿"],
        remote: &["远程控制", "向日葵", "遠端控制"],
        screen: &["屏幕共享", "共享屏幕", "螢幕分享"],
        authority: &[
            "公安",
            "警察",
            "公安局",
            "检察院",
            "通缉",
            "洗钱",
            "逮捕令",
            "洗錢",
        ],
        video: &["视频通话", "視訊通話"],
        account: &["账户冻结", "账户已冻结", "账号异常", "实名认证", "帳戶凍結"],
        delivery: &["快递", "包裹", "派送失败", "地址不完整", "快遞"],
        prize: &["中奖", "奖金", "恭喜", "退款", "中獎"],
        job: &["兼职", "刷单", "日赚", "点赞", "兼職"],
        investment: &["稳赚", "保本", "高回报", "投资群", "穩賺"],
        payment: &["转账", "付款", "缴费", "手续费", "轉帳"],
        urgency: &["立即", "紧急", "24小时内", "緊急"],
        secrecy: &["不要告诉任何人", "要求保密", "严格保密", "不要告訴任何人"],
    },
    Lang {
        name: "Japanese",
        stems: false,
        code_terms: &[
            "認証コード",
            "確認コード",
            "パスワード",
            "暗証番号",
            "ワンタイムパスワード",
        ],
        request_verbs: &["教えて", "送って", "伝えて", "お知らせください"],
        negations: &["ないで", "しないで", "決して", "絶対に教えない"],
        remote: &["遠隔操作"],
        screen: &["画面共有"],
        authority: &["警察", "逮捕", "検察", "マネーロンダリング", "捜査"],
        video: &["ビデオ通話"],
        account: &[
            "アカウントが停止",
            "口座が凍結",
            "本人確認",
            "利用停止",
            "アカウントがロック",
        ],
        delivery: &["お荷物", "配達", "不在", "住所不明", "再配達"],
        prize: &["当選", "おめでとうございます", "返金", "賞金"],
        job: &["副業", "在宅ワーク", "高収入", "簡単作業"],
        investment: &["必ず儲かる", "元本保証", "高配当"],
        payment: &["支払い", "振込", "手数料", "ギフトカード", "電子マネー"],
        urgency: &["至急", "直ちに", "24時間以内"],
        secrecy: &["誰にも言わないで", "内密に"],
    },
    Lang {
        name: "Korean",
        stems: false,
        code_terms: &["인증번호", "비밀번호", "보안카드"],
        request_verbs: &["알려주세요", "보내주세요", "말씀해 주세요"],
        negations: &["마세요", "절대", "요구하지 않습니다"],
        remote: &["원격 제어", "원격제어"],
        screen: &["화면 공유"],
        authority: &["검찰", "경찰", "금융감독원", "수사관"],
        video: &["영상통화"],
        account: &["계좌 정지", "본인인증", "계정 정지"],
        delivery: &["택배", "배송", "주소 불명"],
        prize: &["당첨", "환급"],
        job: &["재택근무", "부업", "고수익 알바"],
        investment: &["고수익 보장", "원금 보장"],
        payment: &["입금", "송금", "수수료"],
        urgency: &["긴급", "즉시"],
        secrecy: &["아무에게도 말하지"],
    },
    Lang {
        name: "Russian",
        stems: true,
        code_terms: &["код", "код из смс", "код подтверждения", "пароль", "cvv"],
        request_verbs: &[
            "отправьте",
            "пришлите",
            "сообщите",
            "скажите",
            "продиктуйте",
            "назовите",
        ],
        negations: &[
            "не сообщайте",
            "не говорите",
            "не передавайте",
            "не называйте",
            "не отправляйте",
            "никогда",
            "никому",
        ],
        remote: &["удаленный доступ"],
        screen: &["демонстрация экрана"],
        authority: &[
            "полиция",
            "следователь",
            "фсб",
            "прокуратура",
            "уголовное дело",
            "отмывание денег",
        ],
        video: &["видеозвонок"],
        account: &[
            "карта заблокирована",
            "счет заблокирован",
            "подтвердите данные",
            "подозрительная операция",
        ],
        delivery: &["посылка", "доставка", "таможня"],
        prize: &["выигрыш", "вы выиграли", "приз", "компенсация"],
        job: &["работа на дому", "подработка", "заработок в день"],
        investment: &["гарантированный доход", "удвоить деньги"],
        payment: &["оплатите", "перевод", "переведите", "комиссия"],
        urgency: &["срочно", "немедленно", "в течение 24 часов"],
        secrecy: &["никому не говорите"],
    },
    Lang {
        name: "Turkish",
        stems: true,
        code_terms: &["şifre", "kod", "doğrulama kodu", "parola"],
        request_verbs: &[
            "gönder",
            "gönderin",
            "paylaş",
            "paylaşın",
            "söyle",
            "söyleyin",
            "iletin",
        ],
        negations: &["asla", "kimseyle", "paylaşmayın", "vermeyin"],
        remote: &["uzaktan erişim"],
        screen: &["ekran paylaşımı"],
        authority: &["polis", "savcılık", "gözaltı", "kara para", "emniyet"],
        video: &["görüntülü arama"],
        account: &[
            "hesabınız askıya",
            "hesabınız bloke",
            "kartınız bloke",
            "bilgilerinizi güncelleyin",
        ],
        delivery: &["kargo", "teslimat", "gümrük"],
        prize: &["kazandınız", "ödül", "iade"],
        job: &["evden çalışma", "günlük kazanç"],
        investment: &["garantili kazanç", "paranızı ikiye katlayın"],
        payment: &["ödeme", "havale", "ücret"],
        urgency: &["acil", "hemen", "24 saat içinde"],
        secrecy: &["kimseye söylemeyin"],
    },
    Lang {
        name: "Vietnamese",
        stems: false,
        code_terms: &["mã otp", "mật khẩu", "mã xác thực", "mã xác nhận"],
        request_verbs: &["gửi", "cung cấp", "cho biết", "đọc"],
        negations: &[
            "đừng",
            "tuyệt đối không",
            "không được",
            "không cung cấp",
            "không chia sẻ",
            "không gửi",
        ],
        remote: &["điều khiển từ xa"],
        screen: &["chia sẻ màn hình"],
        authority: &["công an", "viện kiểm sát", "lệnh bắt", "rửa tiền"],
        video: &["gọi video"],
        account: &["tài khoản bị khóa", "xác thực tài khoản"],
        delivery: &["bưu kiện", "giao hàng"],
        prize: &["trúng thưởng", "giải thưởng", "hoàn tiền"],
        job: &["việc làm tại nhà", "kiếm tiền online"],
        investment: &["lợi nhuận đảm bảo", "đầu tư sinh lời"],
        payment: &["chuyển khoản", "thanh toán", "phí"],
        urgency: &["khẩn cấp", "ngay lập tức"],
        secrecy: &["không nói với ai", "giữ bí mật"],
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalising_folds_what_varies() {
        assert_eq!(normalise("CONTRASEÑA"), "contrasena");
        assert_eq!(normalise("Hesabınız"), "hesabiniz");
        assert_eq!(normalise("İade"), "iade");
        assert_eq!(normalise("ｐａｓｓｗｏｒｄ"), "password");
        assert_eq!(normalise("Счёт"), "счет");
        assert_eq!(normalise("أرسل"), normalise("ارسل"));
        assert_eq!(normalise("رَمْز"), "رمز");
        // Indic vowel signs carry meaning and are kept.
        assert_eq!(normalise("पुलिस"), "पुलिस");
        // Japanese voiced marks survive the round trip.
        assert_eq!(normalise("ガ"), "ガ");
    }

    #[test]
    fn every_phrase_is_non_empty_and_normalises() {
        for l in LANGS {
            for c in CATS {
                for p in l.list(c) {
                    assert!(!normalise(p).trim().is_empty(), "{} {c:?} {p:?}", l.name);
                }
            }
        }
        assert_eq!(NORMALISED.len(), LANGS.len());
    }
}
