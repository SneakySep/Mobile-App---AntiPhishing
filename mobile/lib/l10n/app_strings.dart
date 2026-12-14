import 'package:flutter/material.dart';

/// All user-facing copy, in English and Filipino/Taglish.
///
/// Hand-rolled rather than ARB codegen so the tree stays self-contained and
/// `flutter analyze` has nothing generated to fight. [AppStrings.of] falls back
/// to English when no delegate is present, which keeps widget tests that pump a
/// bare `MaterialApp` working unchanged.
class AppStrings {
  const AppStrings(this.locale);

  final Locale locale;

  static AppStrings of(BuildContext context) =>
      Localizations.of<AppStrings>(context, AppStrings) ??
      const AppStrings(Locale('en'));

  static const LocalizationsDelegate<AppStrings> delegate =
      _AppStringsDelegate();

  static const Locale english = Locale('en');
  static const Locale filipino = Locale('fil');
  static const List<Locale> supportedLocales = [english, filipino];

  bool get isFilipino => locale.languageCode == 'fil';

  String _t(String key) {
    final map = isFilipino ? _fil : _en;
    return map[key] ?? _en[key] ?? key;
  }

  // --- common ---
  String get appName => _t('appName');
  String get cancel => _t('cancel');
  String get close => _t('close');
  String get done => _t('done');
  String get clear => _t('clear');
  String get retry => _t('retry');

  // --- dashboard ---
  String get checkHeading => _t('checkHeading');
  String get checkIntro => _t('checkIntro');
  String get checkButton => _t('checkButton');
  String get checkingButton => _t('checkingButton');
  String get scanQrButton => _t('scanQrButton');
  String get nothingToPaste => _t('nothingToPaste');
  String get pasteTooltip => _t('pasteTooltip');
  String get historyTooltip => _t('historyTooltip');
  String get settingsTooltip => _t('settingsTooltip');
  String get testUrlsTooltip => _t('testUrlsTooltip');
  String get privacyStatement => _t('privacyStatement');
  String get appearanceTitle => _t('appearanceTitle');
  String get themeSystem => _t('themeSystem');
  String get themeLight => _t('themeLight');
  String get themeDark => _t('themeDark');

  // --- shield card ---
  String get shieldOnTitle => _t('shieldOnTitle');
  String get shieldOffTitle => _t('shieldOffTitle');
  String get shieldOnBody => _t('shieldOnBody');
  String get shieldOffBody => _t('shieldOffBody');
  String get shieldEnable => _t('shieldEnable');

  // --- verdict ---
  String get verdictSafe => _t('verdictSafe');
  String get verdictSuspicious => _t('verdictSuspicious');
  String get verdictDangerous => _t('verdictDangerous');
  String get guidanceSafe => _t('guidanceSafe');
  String get guidanceSuspicious => _t('guidanceSuspicious');
  String get guidanceDangerous => _t('guidanceDangerous');
  String get subtitleNoSignals => _t('subtitleNoSignals');
  String get subtitleUnverified => _t('subtitleUnverified');
  String get subtitleScamSignals => _t('subtitleScamSignals');
  String get checkingCloud => _t('checkingCloud');
  String verifiedAs(String institution) =>
      isFilipino ? 'Beripikado: $institution' : 'Verified: $institution';
  String pretendingToBe(String brand) => isFilipino
      ? 'Nagpapanggap na ${brand.toUpperCase()}'
      : 'Pretending to be ${brand.toUpperCase()}';

  // --- result sheet / breakdown ---
  String get whyHeading => _t('whyHeading');
  String get trusted => _t('trusted');
  String get realDestination => _t('realDestination');
  String get linkChecked => _t('linkChecked');
  String get cloudFallback => _t('cloudFallback');
  String get invalidInput => _t('invalidInput');
  String get ntcDialFallback => _t('ntcDialFallback');
  String get reportScam => _t('reportScam');
  String get getHelpNtc => _t('getHelpNtc');
  String shortenedFrom(String url) =>
      isFilipino ? 'Pinaikli mula sa $url' : 'Shortened from $url';

  // --- history ---
  String get historyTitle => _t('historyTitle');
  String get clearHistoryTooltip => _t('clearHistoryTooltip');
  String get clearHistoryTitle => _t('clearHistoryTitle');
  String get clearHistoryBody => _t('clearHistoryBody');
  String get noChecks => _t('noChecks');
  String get noChecksBody => _t('noChecksBody');
  String get deleteTooltip => _t('deleteTooltip');
  String couldNotLoadHistory(String error) =>
      isFilipino ? 'Hindi ma-load ang kasaysayan: $error' : 'Could not load history: $error';

  // --- settings ---
  String get settingsTitle => _t('settingsTitle');
  String get protectionSection => _t('protectionSection');
  String get cloudToggleTitle => _t('cloudToggleTitle');
  String get cloudToggleSub => _t('cloudToggleSub');
  String get linkShield => _t('linkShield');
  String get shieldOnSub => _t('shieldOnSub');
  String get shieldOffSub => _t('shieldOffSub');
  String get aboutSection => _t('aboutSection');
  String get dataVersion => _t('dataVersion');
  String get ntcHotline => _t('ntcHotline');
  String get ntcHotlineValue => _t('ntcHotlineValue');
  String get privacySection => _t('privacySection');
  String get historyLocalNote => _t('historyLocalNote');

  // --- report ---
  String get reportTitle => _t('reportTitle');
  String get ntcCardTitle => _t('ntcCardTitle');
  String get ntcCardBody => _t('ntcCardBody');
  String get copy7726 => _t('copy7726');
  String get call1555 => _t('call1555');
  String get reportToSafeLink => _t('reportToSafeLink');
  String get reportIntro => _t('reportIntro');
  String get fieldUrl => _t('fieldUrl');
  String get fieldUrlHint => _t('fieldUrlHint');
  String get fieldSender => _t('fieldSender');
  String get fieldSenderHint => _t('fieldSenderHint');
  String get fieldCategory => _t('fieldCategory');
  String get fieldNote => _t('fieldNote');
  String get errorNeedTarget => _t('errorNeedTarget');
  String get errorInvalidUrl => _t('errorInvalidUrl');
  String get sendReport => _t('sendReport');
  String get sending => _t('sending');
  String get reportSentTitle => _t('reportSentTitle');
  String get categorySmishing => _t('categorySmishing');
  String get categoryPhishing => _t('categoryPhishing');
  String get categoryQuishing => _t('categoryQuishing');
  String get categoryVishing => _t('categoryVishing');
  String get categoryInvestment => _t('categoryInvestment');
  String get categoryOther => _t('categoryOther');
  String copied(String value) => isFilipino ? 'Nakopya ang $value' : '$value copied';
  String dialNumber(String number) => isFilipino
      ? 'I-dial ang $number mula sa iyong telepono.'
      : 'Dial $number from your phone.';

  // --- qr ---
  String get qrTitle => _t('qrTitle');
  String get qrTorch => _t('qrTorch');
  String get qrHint => _t('qrHint');
  String get qrPermission => _t('qrPermission');
  String get qrUnsupported => _t('qrUnsupported');
  String get qrError => _t('qrError');

  // --- signal chips ---
  String impersonatesBrand(String brand) => isFilipino
      ? 'Nagpapanggap na ${brand.toUpperCase()}'
      : 'Impersonates ${brand.toUpperCase()}';
  String brandInSubdomain(String brand) => isFilipino
      ? "Ginagamit ang '${brand.toUpperCase()}' sa subdomain"
      : "Uses '${brand.toUpperCase()}' in the subdomain";

  /// Plain-language chip text for a signal code. Falls back to the engine's own
  /// [fallback] sentence when the code is unknown (e.g. a cloud-only signal).
  String signalLabel(String code, {String? brand, String? fallback}) {
    switch (code) {
      case 'IP_HOST':
        return _t('sigIpHost');
      case 'PUNYCODE':
        return _t('sigPunycode');
      case 'AT_REDIRECT':
        return _t('sigAtRedirect');
      case 'USERINFO':
        return _t('sigUserinfo');
      case 'SUSPICIOUS_TLD':
        return _t('sigSuspiciousTld');
      case 'EXCESS_SUBDOMAINS':
        return _t('sigExcessSubdomains');
      case 'LONG_URL':
        return _t('sigLongUrl');
      case 'HYPHEN_STUFFED':
        return _t('sigHyphenStuffed');
      case 'HIGH_ENTROPY':
        return _t('sigHighEntropy');
      case 'DIGIT_HEAVY':
        return _t('sigDigitHeavy');
      case 'NON_STANDARD_PORT':
        return _t('sigNonStandardPort');
      case 'SHORTENER':
        return _t('sigShortener');
      case 'ENCODED_PAYLOAD':
        return _t('sigEncodedPayload');
      case 'KEYWORD_PATH':
        return _t('sigKeywordPath');
      case 'ALLOWLISTED':
        return _t('sigAllowlisted');
      case 'BRAND_IMPERSONATION':
        return brand != null ? impersonatesBrand(brand) : _t('sigBrandInPath');
      case 'BRAND_IN_SUBDOMAIN':
        return brand != null ? brandInSubdomain(brand) : _t('sigBrandInPath');
      case 'BRAND_IN_PATH':
        return brand != null ? impersonatesBrand(brand) : _t('sigBrandInPath');
      case 'LOOKALIKE_DOMAIN':
        return _t('sigLookalike');
      case 'URGENCY_CONTEXT':
        return _t('sigUrgency');
      case 'URGENCY_TAGLISH':
        return _t('sigUrgencyTaglish');
      case 'NEW_DOMAIN':
        return _t('sigNewDomain');
      case 'VERY_NEW_DOMAIN':
        return _t('sigVeryNewDomain');
      case 'WHOIS_UNKNOWN':
        return _t('sigWhoisUnknown');
      case 'EXPIRED_DOMAIN':
        return _t('sigExpiredDomain');
      case 'NEW_CERT':
        return _t('sigNewCert');
      case 'BAD_CERT':
        return _t('sigBadCert');
      case 'CERT_HOSTNAME_MISMATCH':
        return _t('sigCertMismatch');
      case 'SELF_SIGNED':
        return _t('sigSelfSigned');
      case 'REDIRECT_CHAIN':
        return _t('sigRedirectChain');
      case 'REDIRECT_TO_NEW_DOMAIN':
        return _t('sigRedirectNewDomain');
      case 'UNREACHABLE':
        return _t('sigUnreachable');
      case 'SAFE_BROWSING_HIT':
        return _t('sigSafeBrowsing');
      case 'VIRUSTOTAL_HIT':
        return _t('sigVirusTotal');
      case 'VIRUSTOTAL_SUSPICIOUS':
        return _t('sigVirusTotalSuspicious');
      case 'COMMUNITY_BLOCKED':
        return _t('sigCommunityBlocked');
      default:
        return fallback ?? code;
    }
  }
}

class _AppStringsDelegate extends LocalizationsDelegate<AppStrings> {
  const _AppStringsDelegate();

  @override
  bool isSupported(Locale locale) =>
      locale.languageCode == 'en' || locale.languageCode == 'fil';

  @override
  Future<AppStrings> load(Locale locale) async => AppStrings(locale);

  @override
  bool shouldReload(LocalizationsDelegate<AppStrings> old) => false;
}

const Map<String, String> _en = {
  'appName': 'SafeLink PH',
  'cancel': 'Cancel',
  'close': 'Close',
  'done': 'Done',
  'clear': 'Clear',
  'retry': 'Try again',
  'checkHeading': 'Check a link',
  'checkIntro':
      'Paste the whole message. We find the link and check it here on your phone.',
  'checkButton': 'Check this link',
  'checkingButton': 'Checking…',
  'scanQrButton': 'Scan a QR code',
  'nothingToPaste': 'Nothing to paste.',
  'pasteTooltip': 'Paste from clipboard',
  'historyTooltip': 'History',
  'settingsTooltip': 'Settings',
  'testUrlsTooltip': 'Test URLs',
  'privacyStatement':
      'For a deep check we send the link, plus any short pressure-language phrases found in the message. Your message text, OTPs and sender details never leave this phone.',
  'appearanceTitle': 'Appearance',
  'themeSystem': 'System',
  'themeLight': 'Light',
  'themeDark': 'Dark',
  'shieldOnTitle': 'Link shield is on',
  'shieldOffTitle': 'Link shield is off',
  'shieldOnBody':
      'We check links in your notifications and warn you before you tap.',
  'shieldOffBody':
      'Turn it on so we can warn you about scam links in your messages.',
  'shieldEnable': 'Turn on link shield',
  'verdictSafe': 'Safe',
  'verdictSuspicious': 'Be careful',
  'verdictDangerous': 'Dangerous',
  'guidanceSafe':
      'This link belongs to a verified organisation. Still check that the message makes sense before you tap.',
  'guidanceSuspicious':
      'We could not confirm this link is legitimate. Do not enter your password, PIN, or OTP. Open the official app instead.',
  'guidanceDangerous':
      'Do not open this link. It shows the signs of a scam. If you already entered details, contact your bank immediately.',
  'subtitleNoSignals': 'No scam signals found',
  'subtitleUnverified': 'Unverified link',
  'subtitleScamSignals': 'Scam signals detected',
  'checkingCloud': 'Checking the destination in the cloud…',
  'whyHeading': 'Why',
  'trusted': 'trusted',
  'realDestination': 'Real destination',
  'linkChecked': 'Link checked',
  'cloudFallback':
      'Deep check unavailable, so this result comes from your phone only.',
  'invalidInput':
      'That does not look like a link we can check. Paste the full message, or a web address starting with http or https.',
  'ntcDialFallback': 'Dial 1555 from your phone, or forward the message to 7726.',
  'reportScam': 'Report this scam',
  'getHelpNtc': 'Get help from NTC (1555)',
  'historyTitle': 'History',
  'clearHistoryTooltip': 'Clear history',
  'clearHistoryTitle': 'Clear history?',
  'clearHistoryBody':
      'This removes every link you have checked on this phone. It cannot be undone.',
  'noChecks': 'No checks yet',
  'noChecksBody':
      'Links you check will appear here. They stay on this phone and are never uploaded.',
  'deleteTooltip': 'Delete',
  'settingsTitle': 'Settings',
  'protectionSection': 'Protection',
  'cloudToggleTitle': 'Deep check in the cloud',
  'cloudToggleSub':
      'Sends the link, plus short pressure phrases found in the message, for domain-age, certificate, and threat intelligence checks. Turn this off to stay fully offline.',
  'linkShield': 'Link shield',
  'shieldOnSub': 'On — checking links in your notifications',
  'shieldOffSub': 'Off — tap to enable in system settings',
  'aboutSection': 'About',
  'dataVersion': 'Allowlist version',
  'ntcHotline': 'NTC hotline',
  'ntcHotlineValue': '1555 · forward scams to 7726',
  'privacySection': 'Privacy',
  'historyLocalNote':
      'Scan history is stored on this phone only. It is never uploaded, and it does not contain the messages your links came from.',
  'reportTitle': 'Report a scam',
  'ntcCardTitle': 'Report to the NTC',
  'ntcCardBody':
      'Forward the scam message to 7726, or call the NTC hotline 1555. This is free and takes a minute.',
  'copy7726': 'Copy 7726',
  'call1555': 'Call 1555',
  'reportToSafeLink': 'Report to SafeLink PH',
  'reportIntro':
      'Your report helps warn other people. Do not include OTPs, PINs, or your account balance.',
  'fieldUrl': 'Scam link (optional)',
  'fieldUrlHint': 'https://…',
  'fieldSender': 'Sender number or ID (optional)',
  'fieldSenderHint': '+639171234567 or GLOBE',
  'fieldCategory': 'Type of scam',
  'fieldNote': 'What happened? (optional)',
  'errorNeedTarget': 'Add the link or the sender number.',
  'errorInvalidUrl': 'Enter a valid web link, or leave the link field blank.',
  'sendReport': 'Send report',
  'sending': 'Sending…',
  'reportSentTitle': 'Report sent',
  'categorySmishing': 'Scam text message',
  'categoryPhishing': 'Phishing link',
  'categoryQuishing': 'Scam QR code',
  'categoryVishing': 'Scam phone call',
  'categoryInvestment': 'Investment scam',
  'categoryOther': 'Something else',
  'qrTitle': 'Scan a QR code',
  'qrTorch': 'Torch',
  'qrHint':
      'Point the camera at the QR code. We check where it leads before anything opens.',
  'qrPermission': 'Camera access is off. Turn it on in Settings to scan QR codes.',
  'qrUnsupported': 'This device cannot scan QR codes.',
  'qrError': 'The camera could not start.',
  // signal chips
  'sigIpHost': 'Points to a raw IP address',
  'sigPunycode': 'Hidden characters in the domain',
  'sigAtRedirect': 'Hides its real destination',
  'sigUserinfo': 'Credentials embedded in the link',
  'sigSuspiciousTld': 'Unusual domain ending',
  'sigExcessSubdomains': 'Too many subdomains',
  'sigLongUrl': 'Unusually long link',
  'sigHyphenStuffed': 'Hyphen-stuffed domain',
  'sigHighEntropy': 'Random-looking domain',
  'sigDigitHeavy': 'Digit-heavy domain',
  'sigNonStandardPort': 'Unusual port',
  'sigShortener': 'Shortened link',
  'sigEncodedPayload': 'Double-encoded destination',
  'sigKeywordPath': 'Credential-harvesting words',
  'sigAllowlisted': 'Verified official domain',
  'sigBrandInPath': 'Mentions a brand name',
  'sigLookalike': 'Looks like a well-known name',
  'sigUrgency': 'Pressuring language',
  'sigUrgencyTaglish': 'Pressuring language (Taglish)',
  'sigNewDomain': 'Recently registered domain',
  'sigVeryNewDomain': 'Very new domain',
  'sigWhoisUnknown': 'Registration unverified',
  'sigExpiredDomain': 'Expired domain',
  'sigNewCert': 'New security certificate',
  'sigBadCert': 'Invalid certificate',
  'sigCertMismatch': 'Certificate does not match',
  'sigSelfSigned': 'Self-signed certificate',
  'sigRedirectChain': 'Bounces through redirects',
  'sigRedirectNewDomain': 'Redirects to another domain',
  'sigUnreachable': 'Cannot be reached',
  'sigSafeBrowsing': 'Flagged by Google Safe Browsing',
  'sigVirusTotal': 'Flagged by VirusTotal',
  'sigVirusTotalSuspicious': 'Marked suspicious by VirusTotal',
  'sigCommunityBlocked': 'Reported by SafeLink PH users',
};

const Map<String, String> _fil = {
  'appName': 'SafeLink PH',
  'cancel': 'Kanselahin',
  'close': 'Isara',
  'done': 'Tapos',
  'clear': 'Burahin',
  'retry': 'Subukan muli',
  'checkHeading': 'Suriin ang isang link',
  'checkIntro':
      'I-paste ang buong mensahe. Hahanapin namin ang link at susuriin dito sa phone mo.',
  'checkButton': 'Suriin ang link',
  'checkingButton': 'Sinusuri…',
  'scanQrButton': 'I-scan ang QR code',
  'nothingToPaste': 'Walang ma-paste.',
  'pasteTooltip': 'I-paste mula sa clipboard',
  'historyTooltip': 'Kasaysayan',
  'settingsTooltip': 'Settings',
  'testUrlsTooltip': 'Test URLs',
  'privacyStatement':
      'Para sa mas malalim na check, ipinapadala ang link at ang maiikling pariralang naninindak na makikita sa mensahe. Hindi kailanman lumalabas sa phone mo ang buong mensahe, OTP, o detalye ng sender.',
  'appearanceTitle': 'Itsura',
  'themeSystem': 'Sistema',
  'themeLight': 'Maliwanag',
  'themeDark': 'Madilim',
  'shieldOnTitle': 'Naka-on ang link shield',
  'shieldOffTitle': 'Naka-off ang link shield',
  'shieldOnBody':
      'Sinusuri namin ang mga link sa notifications mo at binabalaan ka bago mo i-tap.',
  'shieldOffBody':
      'I-on para mabalaan ka sa mga scam na link sa mga mensahe mo.',
  'shieldEnable': 'I-on ang link shield',
  'verdictSafe': 'Ligtas',
  'verdictSuspicious': 'Mag-ingat',
  'verdictDangerous': 'Delikado',
  'guidanceSafe':
      'Ang link na ito ay sa beripikadong organisasyon. Siguraduhin pa rin na may saysay ang mensahe bago mo i-tap.',
  'guidanceSuspicious':
      'Hindi namin makumpirma na lehitimo ang link na ito. Huwag ilagay ang password, PIN, o OTP. Buksan na lang ang official app.',
  'guidanceDangerous':
      'Huwag buksan ang link na ito. Mukhang scam ito. Kung naipasok mo na ang detalye mo, kontakin agad ang bangko mo.',
  'subtitleNoSignals': 'Walang senyales ng scam',
  'subtitleUnverified': 'Hindi ma-verify na link',
  'subtitleScamSignals': 'May senyales ng scam',
  'checkingCloud': 'Sinusuri ang pupuntahan sa cloud…',
  'whyHeading': 'Bakit',
  'trusted': 'katiwala',
  'realDestination': 'Tunay na pupuntahan',
  'linkChecked': 'Sinuring link',
  'cloudFallback':
      'Hindi available ang mas malalim na check, kaya galing lang sa phone mo ang resultang ito.',
  'invalidInput':
      'Mukhang hindi ito link na masusuri namin. I-paste ang buong mensahe, o isang web address na nagsisimula sa http o https.',
  'ntcDialFallback': 'I-dial ang 1555 mula sa telepono mo, o ipasa ang mensahe sa 7726.',
  'reportScam': 'I-report ang scam na ito',
  'getHelpNtc': 'Humingi ng tulong sa NTC (1555)',
  'historyTitle': 'Kasaysayan',
  'clearHistoryTooltip': 'Burahin ang kasaysayan',
  'clearHistoryTitle': 'Burahin ang kasaysayan?',
  'clearHistoryBody':
      'Buburahin nito ang lahat ng link na sinuri mo sa phone na ito. Hindi na ito maibabalik.',
  'noChecks': 'Wala pang sinuri',
  'noChecksBody':
      'Lalabas dito ang mga link na susuriin mo. Nasa phone mo lang ito at hindi kailanman ina-upload.',
  'deleteTooltip': 'Burahin',
  'settingsTitle': 'Settings',
  'protectionSection': 'Proteksyon',
  'cloudToggleTitle': 'Malalim na check sa cloud',
  'cloudToggleSub':
      'Ipinapadala ang link, kasama ang maiikling pariralang naninindak sa mensahe, para sa domain-age, certificate, at threat intelligence. I-off ito para manatiling fully offline.',
  'linkShield': 'Link shield',
  'shieldOnSub': 'On — sinusuri ang mga link sa notifications mo',
  'shieldOffSub': 'Off — i-tap para i-enable sa system settings',
  'aboutSection': 'Tungkol',
  'dataVersion': 'Bersyon ng allowlist',
  'ntcHotline': 'NTC hotline',
  'ntcHotlineValue': '1555 · ipasa ang scam sa 7726',
  'privacySection': 'Privacy',
  'historyLocalNote':
      'Nasa phone mo lang ang scan history. Hindi ito ina-upload, at wala itong mensaheng pinanggalingan ng mga link.',
  'reportTitle': 'I-report ang scam',
  'ntcCardTitle': 'I-report sa NTC',
  'ntcCardBody':
      'Ipasa ang scam na mensahe sa 7726, o tawagan ang NTC hotline 1555. Libre ito at isang minuto lang.',
  'copy7726': 'Kopyahin ang 7726',
  'call1555': 'Tumawag sa 1555',
  'reportToSafeLink': 'I-report sa SafeLink PH',
  'reportIntro':
      'Nakakatulong ang report mo para mabalaan ang iba. Huwag isama ang OTP, PIN, o balanse ng account.',
  'fieldUrl': 'Scam link (opsyonal)',
  'fieldUrlHint': 'https://…',
  'fieldSender': 'Sender number o ID (opsyonal)',
  'fieldSenderHint': '+639171234567 o GLOBE',
  'fieldCategory': 'Uri ng scam',
  'fieldNote': 'Ano ang nangyari? (opsyonal)',
  'errorNeedTarget': 'Ilagay ang link o ang sender number.',
  'errorInvalidUrl': 'Maglagay ng valid na web link, o iwanang blangko ang link.',
  'sendReport': 'Ipadala ang report',
  'sending': 'Ipinapadala…',
  'reportSentTitle': 'Naipadala ang report',
  'categorySmishing': 'Scam na text',
  'categoryPhishing': 'Phishing link',
  'categoryQuishing': 'Scam na QR code',
  'categoryVishing': 'Scam na tawag',
  'categoryInvestment': 'Investment scam',
  'categoryOther': 'Iba pa',
  'qrTitle': 'I-scan ang QR code',
  'qrTorch': 'Flashlight',
  'qrHint':
      'Itutok ang camera sa QR code. Sinusuri namin ang pupuntahan bago may mabuksan.',
  'qrPermission':
      'Naka-off ang camera access. I-on ito sa Settings para makapag-scan ng QR code.',
  'qrUnsupported': 'Hindi makakapag-scan ng QR code ang device na ito.',
  'qrError': 'Hindi nagawang i-start ang camera.',
  // signal chips
  'sigIpHost': 'Nakaturo sa raw IP address',
  'sigPunycode': 'May nakatagong karakter sa domain',
  'sigAtRedirect': 'Nakatago ang tunay na pupuntahan',
  'sigUserinfo': 'May credentials sa loob ng link',
  'sigSuspiciousTld': 'Kakaibang dulo ng domain',
  'sigExcessSubdomains': 'Masyadong maraming subdomain',
  'sigLongUrl': 'Masyadong mahabang link',
  'sigHyphenStuffed': 'Puno ng hyphen ang domain',
  'sigHighEntropy': 'Mukhang random ang domain',
  'sigDigitHeavy': 'Maraming numero ang domain',
  'sigNonStandardPort': 'Kakaibang port',
  'sigShortener': 'Pinaikling link',
  'sigEncodedPayload': 'Naka-double-encode ang pupuntahan',
  'sigKeywordPath': 'May mga salitang pang-harvest ng credentials',
  'sigAllowlisted': 'Beripikadong official domain',
  'sigBrandInPath': 'Binabanggit ang brand sa link',
  'sigLookalike': 'Mukhang kilalang pangalan',
  'sigUrgency': 'Naninindak na pananalita',
  'sigUrgencyTaglish': 'Naninindak na pananalita (Taglish)',
  'sigNewDomain': 'Bagong rehistrong domain',
  'sigVeryNewDomain': 'Sobrang bagong domain',
  'sigWhoisUnknown': 'Hindi ma-verify ang rehistro',
  'sigExpiredDomain': 'Expired na domain',
  'sigNewCert': 'Bagong security certificate',
  'sigBadCert': 'Hindi valid ang certificate',
  'sigCertMismatch': 'Hindi tugma ang certificate',
  'sigSelfSigned': 'Self-signed certificate',
  'sigRedirectChain': 'Maraming redirect',
  'sigRedirectNewDomain': 'Lumilipat sa ibang domain',
  'sigUnreachable': 'Hindi maabot',
  'sigSafeBrowsing': 'Na-flag ng Google Safe Browsing',
  'sigVirusTotal': 'Na-flag ng VirusTotal',
  'sigVirusTotalSuspicious': 'Suspicious sa VirusTotal',
  'sigCommunityBlocked': 'Ni-report ng mga SafeLink PH user',
};
