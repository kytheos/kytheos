//! Brands that scammers impersonate, and the addresses that really belong to them.
//!
//! The list favours what people in India, the UAE and Singapore receive in scam
//! messages (banks, payment apps, government services, delivery companies,
//! telecoms), plus global platforms. `domains` entries match the domain itself
//! and any subdomain; an entry without a dot is a brand ending such as `.sbi`.
//!
//! Adding a brand: list only addresses confirmed on the brand's own website.
//! A missing official address makes Guardian warn about a real site, so keep
//! `tokens` specific (no generic words) and `domains` complete.

use crate::skeleton::{distance_within, skeleton};
use std::sync::LazyLock;

/// Every brand name as it reads, computed once per process (a Worker instance
/// serves many requests), so a check does not redo it for each link.
static TOKEN_SKELETONS: LazyLock<Vec<(&'static Brand, &'static str, String)>> =
    LazyLock::new(|| {
        BRANDS
            .iter()
            .flat_map(|b| b.tokens.iter().map(move |t| (b, *t, skeleton(t))))
            .collect()
    });

/// Scam words of three letters or more, as they read.
static WORD_SKELETONS: LazyLock<Vec<(&'static str, String)>> = LazyLock::new(|| {
    SCAM_WORDS
        .iter()
        .filter(|w| w.len() >= 3)
        .map(|w| (*w, skeleton(w)))
        .collect()
});

#[derive(Debug, PartialEq, Eq)]
pub struct Brand {
    pub name: &'static str,
    /// Names scammers put in addresses. Lower case ASCII.
    pub tokens: &'static [&'static str],
    /// Registrable domains (and brand endings) that belong to the brand.
    pub domains: &'static [&'static str],
}

pub const BRANDS: &[Brand] = &[
    // Banks, India
    Brand {
        name: "State Bank of India",
        tokens: &[
            "sbi",
            "onlinesbi",
            "statebank",
            "statebankofindia",
            "yonosbi",
        ],
        domains: &[
            "sbi",
            "sbi.co.in",
            "onlinesbi.com",
            "sbicard.com",
            "sbilife.co.in",
            "sbimf.com",
            "sbigeneral.in",
            "sbisecurities.in",
        ],
    },
    Brand {
        name: "HDFC Bank",
        tokens: &["hdfc", "hdfcbank"],
        domains: &[
            "hdfc",
            "hdfcbank",
            "hdfcbank.com",
            "hdfc.com",
            "hdfclife.com",
            "hdfcergo.com",
            "hdfcfund.com",
            "hdfcsec.com",
        ],
    },
    Brand {
        name: "ICICI Bank",
        tokens: &["icici", "icicibank"],
        domains: &[
            "icicibank.com",
            "iciciprulife.com",
            "icicilombard.com",
            "icicidirect.com",
            "icicisecurities.com",
        ],
    },
    Brand {
        name: "Axis Bank",
        tokens: &["axisbank"],
        domains: &["axisbank.com", "axisbank.co.in"],
    },
    Brand {
        name: "Kotak Mahindra Bank",
        tokens: &["kotak", "kotakbank", "kotakmahindra"],
        domains: &["kotak.com", "kotaksecurities.com", "kotaklife.com"],
    },
    Brand {
        name: "Punjab National Bank",
        tokens: &["pnbindia"],
        domains: &["pnbindia.in"],
    },
    Brand {
        name: "Bank of Baroda",
        tokens: &["bankofbaroda", "bobibanking", "bobworld"],
        domains: &["bankofbaroda.in", "bankofbaroda.com", "bobibanking.com"],
    },
    Brand {
        name: "Canara Bank",
        tokens: &["canarabank"],
        domains: &["canarabank.com"],
    },
    // Payments
    Brand {
        name: "Paytm",
        tokens: &["paytm"],
        domains: &["paytm.com", "paytm.in", "paytmbank.com", "paytmmoney.com"],
    },
    Brand {
        name: "PhonePe",
        tokens: &["phonepe"],
        domains: &["phonepe.com"],
    },
    Brand {
        name: "NPCI and BHIM UPI",
        tokens: &["npci", "bhimupi"],
        domains: &["npci.org.in", "bhimupi.org.in"],
    },
    Brand {
        name: "PayPal",
        tokens: &["paypal"],
        domains: &["paypal.com", "paypal.me", "paypalobjects.com"],
    },
    // Government, India
    Brand {
        name: "Income Tax Department",
        tokens: &["incometax", "incometaxindia", "efiling"],
        domains: &["incometax.gov.in", "incometaxindia.gov.in"],
    },
    Brand {
        name: "UIDAI (Aadhaar)",
        tokens: &["uidai", "aadhaar", "aadhar", "myaadhaar"],
        domains: &["uidai.gov.in"],
    },
    Brand {
        name: "EPFO",
        tokens: &["epfo", "epfindia"],
        domains: &["epfindia.gov.in"],
    },
    Brand {
        name: "India Post",
        tokens: &["indiapost"],
        domains: &["indiapost.gov.in"],
    },
    Brand {
        name: "Parivahan (traffic challans)",
        tokens: &["parivahan", "echallan"],
        domains: &["parivahan.gov.in"],
    },
    // Listed before the CBI below, so "cbiuae" is read as this bank, not "CBI" plus "uae".
    Brand {
        name: "Commercial Bank International (UAE)",
        tokens: &["cbiuae"],
        domains: &["cbiuae.com"],
    },
    // Regulators and investigators named in "digital arrest" and KYC scams
    Brand {
        name: "Reserve Bank of India",
        tokens: &["rbi", "reservebank", "reservebankofindia"],
        domains: &["rbi.org.in"],
    },
    Brand {
        name: "Central Bureau of Investigation",
        tokens: &["cbi"],
        domains: &["cbi.gov.in"],
    },
    Brand {
        name: "TRAI",
        tokens: &["trai"],
        domains: &["trai.gov.in"],
    },
    // Delivery
    Brand {
        name: "DHL",
        tokens: &["dhl"],
        domains: &["dhl", "dhl.com", "dhl.de"],
    },
    Brand {
        name: "FedEx",
        tokens: &["fedex"],
        domains: &["fedex", "fedex.com"],
    },
    Brand {
        name: "Blue Dart",
        tokens: &["bluedart"],
        domains: &["bluedart.com"],
    },
    Brand {
        name: "Delhivery",
        tokens: &["delhivery"],
        domains: &["delhivery.com"],
    },
    Brand {
        name: "Aramex",
        tokens: &["aramex"],
        domains: &["aramex.com"],
    },
    Brand {
        name: "Emirates Post",
        tokens: &["emiratespost"],
        domains: &["emiratespost.ae"],
    },
    Brand {
        name: "SingPost",
        tokens: &["singpost"],
        domains: &["singpost.com"],
    },
    // Telecoms
    Brand {
        name: "Jio",
        tokens: &["jio", "myjio", "reliancejio"],
        domains: &["jio", "jio.com", "ril.com"],
    },
    Brand {
        name: "Airtel",
        tokens: &["airtel"],
        domains: &["airtel", "airtel.in", "airtel.com", "airtel.africa"],
    },
    Brand {
        name: "e& (Etisalat)",
        tokens: &["etisalat"],
        domains: &["etisalat.ae", "etisalat.com", "eand.com"],
    },
    Brand {
        name: "Singtel",
        tokens: &["singtel"],
        domains: &["singtel.com"],
    },
    // UAE
    Brand {
        name: "Emirates NBD",
        tokens: &["emiratesnbd"],
        domains: &["emiratesnbd.com"],
    },
    Brand {
        name: "ADCB",
        tokens: &["adcb"],
        domains: &["adcb.com"],
    },
    Brand {
        name: "First Abu Dhabi Bank",
        tokens: &["bankfab"],
        domains: &["bankfab.com"],
    },
    Brand {
        name: "Mashreq",
        tokens: &["mashreq", "mashreqbank"],
        domains: &["mashreq.com", "mashreqbank.com"],
    },
    Brand {
        name: "Dubai Police",
        tokens: &["dubaipolice"],
        domains: &["dubaipolice.gov.ae"],
    },
    Brand {
        name: "UAE Pass",
        tokens: &["uaepass"],
        domains: &["uaepass.ae"],
    },
    Brand {
        name: "Salik",
        tokens: &["salik"],
        domains: &["salik.ae"],
    },
    // Singapore
    Brand {
        name: "DBS and POSB",
        tokens: &["dbs", "dbsbank", "posb"],
        domains: &["dbs.com", "dbs.com.sg", "posb.com.sg"],
    },
    Brand {
        name: "OCBC",
        tokens: &["ocbc"],
        domains: &["ocbc.com", "ocbc.com.sg"],
    },
    Brand {
        name: "UOB",
        tokens: &["uob", "uobgroup"],
        domains: &["uobgroup.com", "uob.com.sg"],
    },
    Brand {
        name: "Singpass",
        tokens: &["singpass"],
        domains: &["singpass.gov.sg"],
    },
    Brand {
        name: "IRAS",
        tokens: &["iras"],
        domains: &["iras.gov.sg"],
    },
    // Global platforms
    Brand {
        name: "Amazon",
        tokens: &["amazon"],
        domains: &[
            "amazon",
            "amazon.com",
            "amazon.in",
            "amazon.ae",
            "amazon.sg",
            "amazon.co.uk",
            "amazon.de",
            "amzn.to",
            "amzn.in",
            "a.co",
        ],
    },
    Brand {
        name: "Apple",
        tokens: &["apple", "icloud", "appleid"],
        domains: &["apple", "apple.com", "icloud.com", "apple.co"],
    },
    Brand {
        name: "Microsoft",
        tokens: &[
            "microsoft",
            "office365",
            "microsoftonline",
            "outlook",
            "onedrive",
        ],
        domains: &[
            "microsoft",
            "microsoft.com",
            "live.com",
            "outlook.com",
            "office.com",
            "office365.com",
            "microsoft365.com",
            "microsoftonline.com",
            "onedrive.com",
            "azure.com",
            "windows.net",
        ],
    },
    Brand {
        name: "Google",
        tokens: &["google", "gmail"],
        domains: &[
            "google",
            "google.com",
            "google.co.in",
            "google.ae",
            "google.com.sg",
            "gmail.com",
            "youtube.com",
            "youtu.be",
            "goo.gl",
            "g.co",
            "googleapis.com",
            "gstatic.com",
            "withgoogle.com",
        ],
    },
    Brand {
        name: "Netflix",
        tokens: &["netflix"],
        domains: &["netflix.com"],
    },
    Brand {
        name: "Facebook",
        tokens: &["facebook"],
        domains: &["facebook.com", "fb.com", "fb.me", "meta.com"],
    },
    Brand {
        name: "Instagram",
        tokens: &["instagram"],
        domains: &["instagram.com"],
    },
    Brand {
        name: "WhatsApp",
        tokens: &["whatsapp"],
        domains: &["whatsapp.com", "whatsapp.net", "wa.me"],
    },
    Brand {
        name: "Telegram",
        tokens: &["telegram"],
        domains: &["telegram.org", "telegram.me", "t.me"],
    },
    Brand {
        name: "LinkedIn",
        tokens: &["linkedin"],
        domains: &["linkedin.com", "lnkd.in"],
    },
    Brand {
        name: "Flipkart",
        tokens: &["flipkart"],
        domains: &["flipkart.com"],
    },
    Brand {
        name: "Binance",
        tokens: &["binance"],
        domains: &["binance.com"],
    },
    Brand {
        name: "Coinbase",
        tokens: &["coinbase"],
        domains: &["coinbase.com"],
    },
    // United States
    Brand {
        name: "IRS",
        tokens: &["irs"],
        domains: &["irs.gov"],
    },
    Brand {
        name: "USPS",
        tokens: &["usps"],
        domains: &["usps.com", "usps.gov"],
    },
    Brand {
        name: "Social Security Administration",
        tokens: &["socialsecurity"],
        domains: &["ssa.gov"],
    },
    Brand {
        name: "Chase",
        tokens: &["chasebank", "chaseonline"],
        domains: &["chase", "chase.com"],
    },
    Brand {
        name: "Bank of America",
        tokens: &["bankofamerica", "bofa"],
        domains: &["bankofamerica.com", "bofa"],
    },
    Brand {
        name: "Wells Fargo",
        tokens: &["wellsfargo"],
        domains: &["wellsfargo.com"],
    },
    Brand {
        name: "Citi",
        tokens: &["citibank"],
        domains: &["citi.com", "citibank.com", "citi"],
    },
    Brand {
        name: "Capital One",
        tokens: &["capitalone"],
        domains: &["capitalone.com", "capitalone"],
    },
    Brand {
        name: "American Express",
        tokens: &["americanexpress", "amex"],
        domains: &["americanexpress.com", "aexp.com", "amex"],
    },
    Brand {
        name: "Zelle",
        tokens: &["zelle", "zellepay"],
        domains: &["zellepay.com"],
    },
    Brand {
        name: "Venmo",
        tokens: &["venmo"],
        domains: &["venmo.com"],
    },
    Brand {
        name: "Cash App",
        tokens: &["cashapp"],
        domains: &["cash.app"],
    },
    // United Kingdom and Ireland
    Brand {
        name: "UK government (HMRC and DVLA)",
        tokens: &["hmrc", "dvla"],
        domains: &["gov.uk"],
    },
    Brand {
        name: "Royal Mail",
        tokens: &["royalmail"],
        domains: &["royalmail.com"],
    },
    Brand {
        name: "Evri",
        tokens: &["evri"],
        domains: &["evri.com"],
    },
    Brand {
        name: "Barclays",
        tokens: &["barclays"],
        domains: &["barclays.co.uk", "barclays.com", "barclays"],
    },
    Brand {
        name: "HSBC",
        tokens: &["hsbc"],
        domains: &[
            "hsbc",
            "hsbc.com",
            "hsbc.co.uk",
            "hsbc.co.in",
            "hsbc.com.hk",
            "hsbc.com.sg",
            "hsbc.ae",
            "hsbc.com.au",
            "hsbc.com.my",
            "hsbc.com.mx",
            "hsbc.com.cn",
            "hsbc.com.tw",
            "hsbc.co.id",
            "hsbc.fr",
            "hsbc.de",
        ],
    },
    Brand {
        name: "Lloyds Bank",
        tokens: &["lloydsbank"],
        domains: &["lloydsbank.com", "lloydsbankinggroup.com"],
    },
    Brand {
        name: "NatWest",
        tokens: &["natwest"],
        domains: &["natwest.com"],
    },
    Brand {
        name: "Santander",
        tokens: &["santander"],
        domains: &[
            "santander.com",
            "santander.co.uk",
            "santander.com.br",
            "santander.es",
        ],
    },
    Brand {
        name: "Revolut",
        tokens: &["revolut"],
        domains: &["revolut.com"],
    },
    // Canada
    Brand {
        name: "Canada Revenue Agency",
        tokens: &["canadarevenue"],
        domains: &["canada.ca"],
    },
    Brand {
        name: "Canada Post",
        tokens: &["canadapost"],
        domains: &["canadapost-postescanada.ca", "canadapost.ca"],
    },
    Brand {
        name: "Interac",
        tokens: &["interac"],
        domains: &["interac.ca"],
    },
    Brand {
        name: "RBC Royal Bank",
        tokens: &["rbcroyalbank"],
        domains: &["rbcroyalbank.com", "rbc.com"],
    },
    // Australia and New Zealand
    // Australia and India both run a "myGov" service.
    Brand {
        name: "myGov",
        tokens: &["mygov"],
        domains: &["my.gov.au", "mygov.in"],
    },
    Brand {
        name: "Australia Post",
        tokens: &["auspost"],
        domains: &["auspost.com.au", "auspost"],
    },
    Brand {
        name: "Linkt",
        tokens: &["linkt"],
        domains: &["linkt.com.au"],
    },
    Brand {
        name: "Commonwealth Bank",
        tokens: &["commbank"],
        domains: &["commbank.com.au", "commbank"],
    },
    Brand {
        name: "Westpac",
        tokens: &["westpac"],
        domains: &["westpac.com.au"],
    },
    Brand {
        name: "ANZ",
        tokens: &["anz"],
        domains: &["anz.com", "anz.com.au", "anz.co.nz", "anz"],
    },
    // Europe
    Brand {
        name: "La Poste",
        tokens: &["laposte"],
        domains: &["laposte.fr", "laposte.net"],
    },
    Brand {
        name: "Chronopost",
        tokens: &["chronopost"],
        domains: &["chronopost.fr"],
    },
    Brand {
        name: "Correos",
        tokens: &["correos"],
        domains: &["correos.es"],
    },
    Brand {
        name: "PostNL",
        tokens: &["postnl"],
        domains: &["postnl.nl"],
    },
    Brand {
        name: "Poste Italiane",
        tokens: &["posteitaliane"],
        domains: &["poste.it", "posteitaliane.it"],
    },
    Brand {
        name: "DPD",
        tokens: &["dpd"],
        domains: &["dpd.com", "dpd.co.uk", "dpd.de", "dpd.fr"],
    },
    Brand {
        name: "BBVA",
        tokens: &["bbva"],
        domains: &["bbva.com", "bbva.es", "bbva.mx"],
    },
    Brand {
        name: "CaixaBank",
        tokens: &["caixabank"],
        domains: &["caixabank.es", "caixabank.com"],
    },
    Brand {
        name: "Deutsche Bank",
        tokens: &["deutschebank"],
        domains: &["db.com", "deutsche-bank.de"],
    },
    Brand {
        name: "Sparkasse",
        tokens: &["sparkasse"],
        domains: &["sparkasse.de"],
    },
    Brand {
        name: "N26",
        tokens: &["n26"],
        domains: &["n26.com"],
    },
    // Latin America
    Brand {
        name: "Nubank",
        tokens: &["nubank"],
        domains: &["nubank.com.br", "nu.com.mx"],
    },
    Brand {
        name: "Itaú",
        tokens: &["itau"],
        domains: &["itau.com.br", "itau"],
    },
    Brand {
        name: "Bradesco",
        tokens: &["bradesco"],
        domains: &["bradesco.com.br", "bradesco"],
    },
    Brand {
        name: "Banco do Brasil",
        tokens: &["bancodobrasil"],
        domains: &["bb.com.br"],
    },
    Brand {
        name: "Caixa",
        tokens: &["caixaeconomica"],
        domains: &["caixa.gov.br"],
    },
    Brand {
        name: "Correios",
        tokens: &["correios"],
        domains: &["correios.com.br"],
    },
    Brand {
        name: "Mercado Pago and Mercado Libre",
        tokens: &["mercadopago", "mercadolibre", "mercadolivre"],
        domains: &[
            "mercadopago.com",
            "mercadolibre.com",
            "mercadolivre.com.br",
            "mercadopago.com.br",
            "mercadolibre.com.mx",
        ],
    },
    Brand {
        name: "Banorte",
        tokens: &["banorte"],
        domains: &["banorte.com"],
    },
    // East Asia
    Brand {
        name: "Alipay",
        tokens: &["alipay"],
        domains: &["alipay.com", "alipay"],
    },
    Brand {
        name: "WeChat",
        tokens: &["wechat", "weixin"],
        domains: &["wechat.com", "weixin.qq.com"],
    },
    Brand {
        name: "ICBC",
        tokens: &["icbc"],
        domains: &["icbc.com.cn", "icbc"],
    },
    Brand {
        name: "Rakuten",
        tokens: &["rakuten"],
        domains: &["rakuten.co.jp", "rakuten.com", "rakuten"],
    },
    Brand {
        name: "Japan Post",
        tokens: &["japanpost"],
        domains: &["japanpost.jp"],
    },
    Brand {
        name: "Yamato Transport",
        tokens: &["kuronekoyamato"],
        domains: &["kuronekoyamato.co.jp"],
    },
    Brand {
        name: "Sagawa Express",
        tokens: &["sagawa"],
        domains: &["sagawa-exp.co.jp"],
    },
    Brand {
        name: "MUFG",
        tokens: &["mufg"],
        domains: &["mufg.jp"],
    },
    Brand {
        name: "SMBC",
        tokens: &["smbc"],
        domains: &["smbc.co.jp"],
    },
    Brand {
        name: "Mizuho",
        tokens: &["mizuho", "mizuhobank"],
        domains: &["mizuhobank.co.jp", "mizuho-fg.co.jp"],
    },
    Brand {
        name: "Naver",
        tokens: &["naver"],
        domains: &["naver.com"],
    },
    Brand {
        name: "Kakao",
        tokens: &["kakao", "kakaotalk"],
        domains: &[
            "kakao.com",
            "kakaocorp.com",
            "kakaopay.com",
            "kakaobank.com",
        ],
    },
    Brand {
        name: "KB Kookmin Bank",
        tokens: &["kbstar"],
        domains: &["kbstar.com"],
    },
    // South and Southeast Asia
    Brand {
        name: "bKash",
        tokens: &["bkash"],
        domains: &["bkash.com"],
    },
    Brand {
        name: "JazzCash",
        tokens: &["jazzcash"],
        domains: &["jazzcash.com.pk"],
    },
    Brand {
        name: "Easypaisa",
        tokens: &["easypaisa"],
        domains: &["easypaisa.com.pk"],
    },
    Brand {
        name: "GCash",
        tokens: &["gcash"],
        domains: &["gcash.com"],
    },
    Brand {
        name: "BCA",
        tokens: &["klikbca"],
        domains: &["bca.co.id", "klikbca.com"],
    },
    Brand {
        name: "Bank Mandiri",
        tokens: &["bankmandiri"],
        domains: &["bankmandiri.co.id"],
    },
    Brand {
        name: "Gojek",
        tokens: &["gojek"],
        domains: &["gojek.com"],
    },
    Brand {
        name: "Shopee",
        tokens: &["shopee"],
        domains: &[
            "shopee.com",
            "shopee.co.id",
            "shopee.sg",
            "shopee.com.my",
            "shopee.ph",
            "shopee.co.th",
            "shopee.vn",
            "shopee.tw",
            "shopee.com.br",
        ],
    },
    Brand {
        name: "Tokopedia",
        tokens: &["tokopedia"],
        domains: &["tokopedia.com"],
    },
    Brand {
        name: "Maybank",
        tokens: &["maybank", "maybank2u"],
        domains: &["maybank.com", "maybank2u.com.my"],
    },
    Brand {
        name: "CIMB",
        tokens: &["cimb"],
        domains: &["cimb.com", "cimb.com.my", "cimbclicks.com.my"],
    },
    Brand {
        name: "Touch 'n Go",
        tokens: &["touchngo"],
        domains: &["touchngo.com.my"],
    },
    Brand {
        name: "Kasikornbank",
        tokens: &["kasikorn", "kasikornbank"],
        domains: &["kasikornbank.com"],
    },
    Brand {
        name: "Vietcombank",
        tokens: &["vietcombank"],
        domains: &["vietcombank.com.vn"],
    },
    // Middle East and Africa
    Brand {
        name: "Absher",
        tokens: &["absher"],
        domains: &["absher.sa"],
    },
    Brand {
        name: "Al Rajhi Bank",
        tokens: &["alrajhi", "alrajhibank"],
        domains: &["alrajhibank.com.sa", "alrajhibank.com"],
    },
    Brand {
        name: "QNB",
        tokens: &["qnb"],
        domains: &["qnb.com"],
    },
    Brand {
        name: "M-Pesa (Safaricom)",
        tokens: &["mpesa", "safaricom"],
        domains: &["safaricom.co.ke"],
    },
    Brand {
        name: "Capitec",
        tokens: &["capitec", "capitecbank"],
        domains: &["capitecbank.co.za"],
    },
    Brand {
        name: "GTBank",
        tokens: &["gtbank"],
        domains: &["gtbank.com"],
    },
    // Global platforms and payment
    Brand {
        name: "TikTok",
        tokens: &["tiktok"],
        domains: &["tiktok.com"],
    },
    Brand {
        name: "X (Twitter)",
        tokens: &["twitter"],
        domains: &["twitter.com", "x.com", "t.co"],
    },
    Brand {
        name: "Discord",
        tokens: &["discord"],
        domains: &["discord.com", "discord.gg", "discordapp.com"],
    },
    Brand {
        name: "Steam",
        tokens: &["steampowered", "steamcommunity"],
        domains: &["steampowered.com", "steamcommunity.com"],
    },
    Brand {
        name: "Roblox",
        tokens: &["roblox"],
        domains: &["roblox.com"],
    },
    Brand {
        name: "Booking.com",
        tokens: &["bookingcom"],
        domains: &["booking.com"],
    },
    Brand {
        name: "Airbnb",
        tokens: &["airbnb"],
        domains: &["airbnb.com"],
    },
    Brand {
        name: "DocuSign",
        tokens: &["docusign"],
        domains: &["docusign.com", "docusign.net"],
    },
    Brand {
        name: "Dropbox",
        tokens: &["dropbox"],
        domains: &["dropbox.com"],
    },
    Brand {
        name: "Adobe",
        tokens: &["adobesign", "adobeid"],
        domains: &["adobe.com"],
    },
    Brand {
        name: "Mastercard",
        tokens: &["mastercard"],
        domains: &["mastercard.com"],
    },
    Brand {
        name: "Western Union",
        tokens: &["westernunion"],
        domains: &["westernunion.com"],
    },
    Brand {
        name: "MoneyGram",
        tokens: &["moneygram"],
        domains: &["moneygram.com"],
    },
    Brand {
        name: "MetaMask",
        tokens: &["metamask"],
        domains: &["metamask.io"],
    },
    Brand {
        name: "Trust Wallet",
        tokens: &["trustwallet"],
        domains: &["trustwallet.com"],
    },
    Brand {
        name: "Ledger",
        tokens: &["ledgerlive", "ledgerwallet"],
        domains: &["ledger.com"],
    },
    // More global platforms, shops and wallets
    Brand {
        name: "Spotify",
        tokens: &["spotify"],
        domains: &["spotify.com"],
    },
    Brand {
        name: "Yahoo",
        tokens: &["yahoo"],
        domains: &["yahoo.com", "yahoo.co.jp"],
    },
    Brand {
        name: "eBay",
        tokens: &["ebay"],
        domains: &["ebay.com", "ebay.co.uk", "ebay.de", "ebay.com.au"],
    },
    Brand {
        name: "AliExpress and Alibaba",
        tokens: &["aliexpress", "alibaba"],
        domains: &["aliexpress.com", "alibaba.com"],
    },
    Brand {
        name: "Temu",
        tokens: &["temu"],
        domains: &["temu.com"],
    },
    Brand {
        name: "Shein",
        tokens: &["shein"],
        domains: &["shein.com"],
    },
    Brand {
        name: "Yandex",
        tokens: &["yandex"],
        domains: &["yandex.ru", "yandex.com", "ya.ru"],
    },
    Brand {
        name: "Sber",
        tokens: &["sberbank"],
        domains: &["sberbank.ru", "sber.ru", "sberbank.com"],
    },
    Brand {
        name: "Klarna",
        tokens: &["klarna"],
        domains: &["klarna.com"],
    },
    Brand {
        name: "Bybit",
        tokens: &["bybit"],
        domains: &["bybit.com"],
    },
    Brand {
        name: "OKX",
        tokens: &["okx"],
        domains: &["okx.com"],
    },
];

/// Platforms where anyone can publish a page under the platform's address.
/// Being on one says nothing about who made the page, so these are never
/// treated as a brand's own address, even when the brand runs the platform.
/// Checked before [`official_brand`].
pub const HOSTING: &[(&str, &str)] = &[
    ("amazonaws.com", "Amazon Web Services"),
    ("googleusercontent.com", "Google"),
    ("storage.googleapis.com", "Google Cloud Storage"),
    ("sites.google.com", "Google Sites"),
    ("docs.google.com", "Google Docs and Forms"),
    ("drive.google.com", "Google Drive"),
    ("forms.gle", "Google Forms"),
    ("forms.office.com", "Microsoft Forms"),
    ("sharepoint.com", "Microsoft SharePoint"),
    ("1drv.ms", "OneDrive"),
    ("web.core.windows.net", "Microsoft Azure"),
    ("blob.core.windows.net", "Microsoft Azure"),
    ("azurewebsites.net", "Microsoft Azure"),
    ("firebaseapp.com", "Firebase"),
    ("web.app", "Firebase"),
    ("pages.dev", "Cloudflare Pages"),
    ("workers.dev", "Cloudflare Workers"),
    ("r2.dev", "Cloudflare R2"),
    ("netlify.app", "Netlify"),
    ("vercel.app", "Vercel"),
    ("github.io", "GitHub Pages"),
    ("glitch.me", "Glitch"),
    ("onrender.com", "Render"),
    ("herokuapp.com", "Heroku"),
    ("ngrok-free.app", "ngrok"),
    ("ngrok.io", "ngrok"),
    ("weebly.com", "Weebly"),
    ("wixsite.com", "Wix"),
    ("blogspot.com", "Blogger"),
    ("wordpress.com", "WordPress.com"),
    ("webflow.io", "Webflow"),
    ("godaddysites.com", "GoDaddy"),
];

/// The hosting platform this host is on, as (platform address, platform name).
pub fn hosting_platform(host: &str) -> Option<(&'static str, &'static str)> {
    HOSTING.iter().find(|(s, _)| under(host, s)).copied()
}

/// Endings only vetted organisations can register.
pub const RESTRICTED_SUFFIXES: &[(&str, &str)] = &[
    ("bank.in", "banks regulated by the Reserve Bank of India"),
    (
        "fin.in",
        "non-bank finance companies regulated by the Reserve Bank of India",
    ),
    ("gov.in", "Indian government bodies"),
    ("nic.in", "Indian government bodies"),
    ("gov.sg", "Singapore government bodies"),
    ("gov.ae", "UAE government bodies"),
    ("gov", "United States government bodies"),
    ("gov.uk", "UK government bodies"),
    ("gov.ie", "Irish government bodies"),
    ("gov.au", "Australian government bodies"),
    ("govt.nz", "New Zealand government bodies"),
    ("gc.ca", "Canadian government bodies"),
    ("gouv.fr", "French government bodies"),
    ("bund.de", "German federal government bodies"),
    ("admin.ch", "Swiss federal government bodies"),
    ("gv.at", "Austrian government bodies"),
    ("gob.es", "Spanish government bodies"),
    ("gov.pt", "Portuguese government bodies"),
    ("gov.it", "Italian government bodies"),
    ("gov.pl", "Polish government bodies"),
    ("gov.br", "Brazilian government bodies"),
    ("gob.mx", "Mexican government bodies"),
    ("gov.za", "South African government bodies"),
    ("gov.ng", "Nigerian government bodies"),
    ("go.ke", "Kenyan government bodies"),
    ("gov.eg", "Egyptian government bodies"),
    ("gov.sa", "Saudi government bodies"),
    ("gov.qa", "Qatari government bodies"),
    ("gov.il", "Israeli government bodies"),
    ("gov.tr", "Turkish government bodies"),
    ("gov.pk", "Pakistani government bodies"),
    ("gov.bd", "Bangladeshi government bodies"),
    ("gov.lk", "Sri Lankan government bodies"),
    ("gov.my", "Malaysian government bodies"),
    ("go.id", "Indonesian government bodies"),
    ("gov.ph", "Philippine government bodies"),
    ("go.th", "Thai government bodies"),
    ("gov.vn", "Vietnamese government bodies"),
    ("gov.cn", "Chinese government bodies"),
    ("gov.hk", "Hong Kong government bodies"),
    ("gov.tw", "Taiwanese government bodies"),
    ("go.jp", "Japanese government bodies"),
    ("go.kr", "Korean government bodies"),
    ("mil", "United States military bodies"),
    ("gob.ar", "Argentine government bodies"),
    ("gob.cl", "Chilean government bodies"),
    ("gov.co", "Colombian government bodies"),
    ("gob.pe", "Peruvian government bodies"),
    (
        "bank",
        "verified banks (the .bank ending checks every registrant)",
    ),
];

/// Words scammers add to a brand name: `sbi-kyc`, `hdfcnetbanking`, `secure-paypal`.
pub const SCAM_WORDS: &[&str] = &[
    "kyc",
    "rekyc",
    "login",
    "signin",
    "verify",
    "verification",
    "update",
    "secure",
    "security",
    "support",
    "care",
    "help",
    "helpdesk",
    "customer",
    "service",
    "netbanking",
    "banking",
    "account",
    "alert",
    "reward",
    "rewards",
    "points",
    "refund",
    "bonus",
    "gift",
    "offer",
    "claim",
    "online",
    "official",
    "portal",
    "unlock",
    "block",
    "blocked",
    "redeem",
    "pay",
    "payment",
    "wallet",
    "delivery",
    "parcel",
    "track",
    "tracking",
    "challan",
    "fine",
    "fines",
    "toll",
    "app",
    "apk",
    "web",
    "id",
    "team",
    "center",
    "centre",
    "india",
    "uae",
    "sg",
];

fn under(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// The brand this host belongs to, when it is one of a brand's own addresses.
/// Hosting platforms (see [`HOSTING`]) never count.
pub fn official_brand(host: &str) -> Option<&'static Brand> {
    if hosting_platform(host).is_some() {
        return None;
    }
    BRANDS
        .iter()
        .find(|b| b.domains.iter().any(|d| under(host, d)))
}

/// The restricted ending this host sits under, with who may register it.
pub fn restricted_suffix(host: &str) -> Option<(&'static str, &'static str)> {
    RESTRICTED_SUFFIXES
        .iter()
        .find(|(s, _)| under(host, s))
        .copied()
}

/// How an address imitates a brand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum How {
    /// Reads the same as the brand name but is spelt with other characters: `paypa1`, `pаypal`.
    LookAlike,
    /// One letter away from the brand name: `hdfcbannk`.
    Typo,
    /// The brand name itself, on a domain the brand does not own: `hdfcbank.xyz`.
    SameName,
    /// The brand name plus a scam word: `sbi-kyc`, `hdfcnetbanking`.
    BrandPlusWord(String),
    /// The brand name plus another word: `amazon-deals`. Weaker than a scam word.
    BrandPlusOther,
    /// The brand name as a subdomain in front of someone else's domain: `sbi.co.in.example.top`.
    Subdomain,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impersonation {
    pub brand: &'static Brand,
    pub how: How,
    /// The part of the address that matched.
    pub matched: String,
}

/// Does this registrable label (Unicode form, lower case) imitate a brand?
pub fn match_label(label: &str) -> Option<Impersonation> {
    let ascii = label.is_ascii();
    let parts: Vec<&str> = label.split('-').filter(|p| !p.is_empty()).collect();
    let part_skels: Vec<String> = parts.iter().map(|p| skeleton(p)).collect();
    let joined: String = parts.concat();
    let skel = skeleton(label);
    let word_skels = &*WORD_SKELETONS;
    let mut weaker: Option<Impersonation> = None;
    let mut typo: Option<Impersonation> = None;

    for (brand, token, tskel) in TOKEN_SKELETONS.iter() {
        let found = |how: How| Impersonation {
            brand,
            how,
            matched: label.to_string(),
        };
        // The brand name exactly.
        if joined == *token {
            return Some(found(How::SameName));
        }
        // Reads the same, spelt differently.
        if &skel == tskel {
            return Some(found(How::LookAlike));
        }
        // One letter away. Short names have too many innocent neighbours. Kept aside
        // until every brand was tried: an exact alias (mercadolivre) beats a typo of
        // another (mercadolibre).
        if typo.is_none()
            && token.len() >= 6
            && ascii
            && distance_within(&joined, token, 1) == Some(1)
        {
            typo = Some(found(How::Typo));
            continue;
        }
        // Brand plus a word, as hyphenated parts: sbi-kyc, secure-paypal, amazon-deals.
        if parts.len() > 1 {
            if let Some(i) = part_skels.iter().position(|p| p == tskel) {
                let scam = parts
                    .iter()
                    .enumerate()
                    .find(|(j, w)| *j != i && SCAM_WORDS.contains(w));
                if let Some((_, w)) = scam {
                    return Some(found(How::BrandPlusWord((*w).to_string())));
                }
                if token.len() >= 4 && weaker.is_none() {
                    weaker = Some(found(How::BrandPlusOther));
                }
                continue;
            }
        }
        // Brand plus a scam word written together: hdfcnetbanking, sbikyc, paypalsecure.
        let rest = skel
            .strip_prefix(tskel.as_str())
            .or_else(|| skel.strip_suffix(tskel.as_str()));
        if let Some(rest) = rest.filter(|r| !r.is_empty()) {
            if let Some((w, _)) = word_skels.iter().find(|(_, ws)| ws == rest) {
                return Some(found(How::BrandPlusWord((*w).to_string())));
            }
        }
    }
    typo.or(weaker)
}

/// Does a subdomain label in front of a foreign domain carry a brand name?
/// `sbi.co.in.kyc-update.example` has `sbi` in front of `kyc-update.example`.
pub fn match_subdomain(labels: &[&str]) -> Option<Impersonation> {
    let skels: Vec<String> = labels.iter().map(|l| skeleton(l)).collect();
    for (brand, token, tskel) in TOKEN_SKELETONS.iter() {
        for (label, skel) in labels.iter().zip(&skels) {
            if token.len() >= 3 && skel == tskel {
                return Some(Impersonation {
                    brand,
                    how: How::Subdomain,
                    matched: (*label).to_string(),
                });
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn how(label: &str) -> Option<(How, &'static str)> {
        match_label(label).map(|i| (i.how, i.brand.name))
    }

    #[test]
    fn official_addresses() {
        assert_eq!(
            official_brand("www.hdfcbank.com").map(|b| b.name),
            Some("HDFC Bank")
        );
        assert_eq!(
            official_brand("retail.onlinesbi.sbi").map(|b| b.name),
            Some("State Bank of India")
        );
        assert!(official_brand("hdfcbank.com.evil.example").is_none());
        assert_eq!(
            official_brand("www.cbiuae.com").map(|b| b.name),
            Some("Commercial Bank International (UAE)")
        );
        // Anyone can publish on these, even though a brand runs them.
        for h in [
            "evil-bucket.s3.ap-south-1.amazonaws.com",
            "storage.googleapis.com",
            "docs.google.com",
            "contoso.sharepoint.com",
            "sbi-kyc.web.app",
        ] {
            assert!(official_brand(h).is_none(), "{h}");
            assert!(hosting_platform(h).is_some(), "{h}");
        }
        assert_eq!(
            official_brand("fonts.googleapis.com").map(|b| b.name),
            Some("Google")
        );
        assert_eq!(
            official_brand("login.windows.net").map(|b| b.name),
            Some("Microsoft")
        );
        assert!(official_brand("nothdfcbank.com").is_none());
        assert_eq!(
            restricted_suffix("www.sbi.bank.in").map(|r| r.0),
            Some("bank.in")
        );
        assert_eq!(
            restricted_suffix("incometax.gov.in").map(|r| r.0),
            Some("gov.in")
        );
        assert!(restricted_suffix("gov.in.example.com").is_none());
    }

    #[test]
    fn impersonation_kinds() {
        assert_eq!(how("hdfcbank"), Some((How::SameName, "HDFC Bank")));
        assert_eq!(how("paypa1"), Some((How::LookAlike, "PayPal")));
        assert_eq!(how("pаypal"), Some((How::LookAlike, "PayPal")));
        assert_eq!(how("hdfcbannk"), Some((How::Typo, "HDFC Bank")));
        assert_eq!(how("flipkrat"), Some((How::Typo, "Flipkart")));
        assert_eq!(
            how("sbi-kyc"),
            Some((How::BrandPlusWord("kyc".into()), "State Bank of India"))
        );
        assert_eq!(
            how("secure-paypal"),
            Some((How::BrandPlusWord("secure".into()), "PayPal"))
        );
        assert_eq!(
            how("hdfcnetbanking"),
            Some((How::BrandPlusWord("netbanking".into()), "HDFC Bank"))
        );
        assert_eq!(
            how("sbikyc"),
            Some((How::BrandPlusWord("kyc".into()), "State Bank of India"))
        );
        assert_eq!(how("amazon-deals"), Some((How::BrandPlusOther, "Amazon")));
        assert_eq!(
            how("rbi-verify"),
            Some((How::BrandPlusWord("verify".into()), "Reserve Bank of India"))
        );
        assert_eq!(
            how("cbiuae"),
            Some((How::SameName, "Commercial Bank International (UAE)"))
        );
        assert_eq!(
            how("trai-kyc"),
            Some((How::BrandPlusWord("kyc".into()), "TRAI"))
        );
    }

    #[test]
    fn innocent_names_do_not_match() {
        for label in [
            "example", "ample", "sbin", "dbsx", "payroll", "jiomart2", "kytheos", "softtask",
            "hdfcx-y", "apples",
        ] {
            assert!(match_label(label).is_none(), "{label}: {:?}", how(label));
        }
    }

    #[test]
    fn brand_in_subdomain() {
        let m = match_subdomain(&["sbi", "co", "in"]);
        assert_eq!(
            m.map(|i| (i.how, i.brand.name)),
            Some((How::Subdomain, "State Bank of India"))
        );
        assert!(match_subdomain(&["www", "mail"]).is_none());
    }

    #[test]
    fn every_official_address_belongs_to_exactly_one_brand() {
        let mut seen = std::collections::HashMap::new();
        for b in BRANDS {
            for d in b.domains {
                if let Some(other) = seen.insert(*d, b.name) {
                    // A shared service name (myGov) may list one address once only.
                    panic!("{d} listed under {other} and {}", b.name);
                }
                // Every address with a dot is recognised as that brand's own.
                if d.contains('.') {
                    assert_eq!(official_brand(d).map(|x| x.name), Some(b.name), "{d}");
                }
            }
        }
    }

    #[test]
    fn ordinary_words_and_sites_are_not_impersonation() {
        // Labels that must not be read as a brand name, a look-alike or brand plus a word.
        for label in [
            "chase",
            "chaser",
            "booking",
            "bookings",
            "ledger",
            "adobe",
            "caixa",
            "bca",
            "visa",
            "line",
            "grab",
            "steam",
            "discard",
            "twister",
            "wikipedia",
            "github",
            "reddit",
            "nytimes",
            "weather",
            "stackoverflow",
            "irish",
            "firstbank",
            "postman",
            "laposta",
        ] {
            let m = match_label(label);
            assert!(
                m.as_ref().is_none_or(|i| i.how == How::Typo),
                "{label}: {:?}",
                m.map(|i| (i.how, i.brand.name))
            );
        }
        // Brand addresses worldwide are recognised as their own.
        for host in [
            "www.irs.gov",
            "www.gov.uk",
            "online.hmrc.gov.uk",
            "www.chase.com",
            "www.santander.com.br",
            "www.mercadolivre.com.br",
            "www.shopee.co.id",
            "www.rakuten.co.jp",
            "www.naver.com",
            "www.alrajhibank.com.sa",
            "www.capitecbank.co.za",
            "my.gov.au",
            "www.mygov.in",
        ] {
            assert!(
                official_brand(host).is_some() || restricted_suffix(host).is_some(),
                "{host}"
            );
        }
    }

    #[test]
    fn government_endings_worldwide() {
        for (host, suffix) in [
            ("www.irs.gov", "gov"),
            ("www.service-public.gouv.fr", "gouv.fr"),
            ("www.gov.br", "gov.br"),
            ("www.e-gov.go.jp", "go.jp"),
            ("www.gov.za", "gov.za"),
            ("www.agenciatributaria.gob.es", "gob.es"),
            ("www.my.gov.au", "gov.au"),
            ("www.example.bank", "bank"),
        ] {
            assert_eq!(restricted_suffix(host).map(|r| r.0), Some(suffix), "{host}");
        }
        assert!(restricted_suffix("gov.example.com").is_none());
        assert!(restricted_suffix("governor.com").is_none());
    }

    #[test]
    fn worldwide_impersonation() {
        assert_eq!(
            how("irs-refund"),
            Some((How::BrandPlusWord("refund".into()), "IRS"))
        );
        assert_eq!(
            how("royalmail-delivery"),
            Some((How::BrandPlusWord("delivery".into()), "Royal Mail"))
        );
        assert_eq!(how("bookingcom"), Some((How::SameName, "Booking.com")));
        // An exact alias wins over a one letter typo of another alias.
        assert_eq!(
            how("mercadolivre"),
            Some((How::SameName, "Mercado Pago and Mercado Libre"))
        );
        assert_eq!(how("booking-com"), Some((How::SameName, "Booking.com")));
        assert_eq!(
            how("mercadolibre-login").map(|x| x.1),
            Some("Mercado Pago and Mercado Libre")
        );
        assert_eq!(
            how("shopee-rewards"),
            Some((How::BrandPlusWord("rewards".into()), "Shopee"))
        );
        assert_eq!(how("santander-kyc").map(|x| x.1), Some("Santander"));
    }

    #[test]
    fn every_brand_owns_its_tokens_domain_shapes() {
        for b in BRANDS {
            assert!(!b.tokens.is_empty() && !b.domains.is_empty(), "{}", b.name);
            for t in b.tokens {
                assert!(
                    t.len() >= 3
                        && t.chars()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
                    "{t}"
                );
            }
            for d in b.domains {
                assert!(
                    d.chars().all(|c| c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || c == '.'
                        || c == '-'),
                    "{d}"
                );
            }
        }
    }
}
