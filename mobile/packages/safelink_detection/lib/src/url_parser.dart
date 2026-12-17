/// URL parsing and structural feature extraction.
///
/// This is the most security-critical file in the engine. Everything downstream
/// trusts `registrableDomain`, and the allowlist is an exact match on it. If
/// `bdo.com.ph` were parsed as registrable domain `com.ph`, then
/// `evil.com.ph` would share a registrable domain with the bank and inherit its
/// trust. That is a total allowlist bypass, so the suffix handling below is
/// deliberately explicit and heavily tested.
///
/// Mirrors `backend/app/services/url_utils.py`. The two must agree.
library;

import 'dart:math' as math;

import 'models.dart';
import 'ph_intel_data.dart';

/// Public suffixes that require one more label to form a registrable domain.
///
/// This is a curated subset of the Public Suffix List covering the suffixes
/// that matter for Philippine traffic plus the multi-label generic suffixes seen
/// in real smishing. It is not the full PSL: shipping the full list would add
/// ~230 KB to the app for suffixes that never appear in PH SMS. The backend uses
/// the real PSL via tldextract, so a URL on an exotic suffix may be parsed more
/// precisely in the cloud — which is the correct direction for the discrepancy
/// to point, since the cloud verdict is the authoritative one.
const Set<String> _multiLabelSuffixes = {
  // Philippines
  'com.ph', 'net.ph', 'org.ph', 'gov.ph', 'edu.ph', 'mil.ph', 'ngo.ph',
  'i.ph', 'id.ph', 'name.ph', 'info.ph', 'biz.ph', 'pro.ph', 'ph',
  // Common multi-label generics
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr',
  'com.sg', 'net.sg', 'org.sg', 'edu.sg', 'gov.sg',
  'com.my', 'net.my', 'org.my', 'gov.my',
  'co.id', 'or.id', 'web.id', 'go.id',
  'com.hk', 'org.hk', 'net.hk', 'gov.hk',
  'com.tw', 'org.tw', 'net.tw', 'gov.tw',
  'co.in', 'net.in', 'org.in', 'gov.in',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.br', 'com.mx', 'com.ar', 'com.tr', 'com.vn', 'com.pk', 'com.bd',
  'co.za', 'co.nz', 'co.th', 'co.il', 'com.ua', 'com.pl', 'com.ru',
  'com.es', 'com.pt', 'com.gr', 'com.eg', 'com.sa', 'com.ae', 'com.qa',
  'com.np', 'com.lk', 'com.mm', 'com.kh', 'com.bn',
};

const Map<String, int> _defaultPorts = {'http': 80, 'https': 443};

const Set<String> _trackingParams = {
  'fbclid', 'gclid', 'utm_source', 'utm_medium', 'utm_campaign', 'utm_term',
  'utm_content', 'utm_id', 'mc_cid', 'mc_eid', '_ga', 'ref', 'referrer',
};

const Set<String> _allowedSchemes = {'http', 'https'};

final RegExp _ipv4Re = RegExp(r'^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$');
final RegExp _hostLabelRe = RegExp(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?$');
/// A whole hostname: DNS labels, or a bracketed/unbracketed IP literal.
final RegExp _hostRe = RegExp(r'^\[?[a-z0-9_.:-]+\]?$');

/// Shannon entropy in bits per character.
double shannonEntropy(String value) {
  if (value.isEmpty) return 0;
  final counts = <String, int>{};
  for (final rune in value.split('')) {
    counts[rune] = (counts[rune] ?? 0) + 1;
  }
  final length = value.length;
  var entropy = 0.0;
  for (final count in counts.values) {
    final p = count / length;
    entropy -= p * (math.log(p) / math.ln2);
  }
  return entropy;
}

/// Parse the non-dotted IPv4 spellings browsers accept (WHATWG URL §4.4).
///
/// `2130706433`, `0x7f000001`, `0177.0.0.1` and `127.1` all navigate to
/// `127.0.0.1` in a browser. Treating them as domain names let them skip the
/// IP-literal signal, so the phone and the cloud must agree they are addresses.
int? _numericIpv4(String host) {
  final candidate = host.replaceAll('[', '').replaceAll(']', '').toLowerCase();
  if (candidate.isEmpty || !RegExp(r'^[0-9a-fx.]+$').hasMatch(candidate)) {
    return null;
  }
  final parts = candidate.split('.');
  if (parts.length > 4) return null;

  final numbers = <int>[];
  for (final part in parts) {
    if (part.isEmpty) return null;
    final int? value;
    if (part.startsWith('0x')) {
      value = int.tryParse(part.substring(2).isEmpty ? '0' : part.substring(2), radix: 16);
    } else if (part.length > 1 && part.startsWith('0')) {
      value = int.tryParse(part.substring(1), radix: 8);
    } else {
      value = int.tryParse(part);
    }
    if (value == null) return null;
    numbers.add(value);
  }

  if (numbers.length == 1) return numbers.first >= 0xFFFFFFFF ? null : numbers.first;

  var total = numbers.last;
  for (var i = 0; i < numbers.length - 1; i++) {
    if (numbers[i] > 255) return null;
    total += numbers[i] << (8 * (3 - i));
  }
  return total > 0xFFFFFFFF ? null : total;
}

/// True when [host] is a bare IPv4 or IPv6 literal.
bool isIpLiteral(String host) {
  final candidate = host.replaceAll('[', '').replaceAll(']', '');
  if (_ipv4Re.hasMatch(candidate)) {
    final parts = candidate.split('.').map(int.tryParse).toList();
    return parts.every((p) => p != null && p >= 0 && p <= 255);
  }
  // IPv6: contains a colon and only hex digits/colons/dots.
  if (candidate.contains(':') &&
      RegExp(r'^[0-9a-fA-F:.]+$').hasMatch(candidate)) {
    return true;
  }
  // Non-dotted IPv4 spellings that a browser resolves to an address.
  return _numericIpv4(candidate) != null;
}

/// Split a host into its registrable domain and everything above it.
///
/// Returns `(registrable, subdomain, suffix)`.
({String registrable, String subdomain, String suffix}) splitHost(String host) {
  final labels = host.split('.').where((l) => l.isNotEmpty).toList();
  if (labels.isEmpty) {
    return (registrable: '', subdomain: '', suffix: '');
  }
  if (labels.length == 1) {
    return (registrable: host, subdomain: '', suffix: '');
  }

  // Find the longest matching multi-label suffix (e.g. 'com.ph' before 'ph').
  for (var take = math.min(3, labels.length - 1); take >= 1; take--) {
    final candidate = labels.sublist(labels.length - take).join('.');
    if (_multiLabelSuffixes.contains(candidate)) {
      final suffix = candidate;
      final suffixLabelCount = take;
      if (labels.length <= suffixLabelCount) {
        // Host *is* the suffix, e.g. 'com.ph'. Nothing registrable.
        return (registrable: host, subdomain: '', suffix: suffix);
      }
      final registrableLabels =
          labels.sublist(labels.length - suffixLabelCount - 1);
      final registrable = registrableLabels.join('.');
      final subdomainLabels =
          labels.sublist(0, labels.length - suffixLabelCount - 1);
      return (
        registrable: registrable,
        subdomain: subdomainLabels.join('.'),
        suffix: suffix,
      );
    }
  }

  // No known suffix: assume the last label is the TLD.
  final suffix = labels.last;
  final registrable = labels.length >= 2
      ? labels.sublist(labels.length - 2).join('.')
      : host;
  final subdomain = labels.length > 2
      ? labels.sublist(0, labels.length - 2).join('.')
      : '';
  return (registrable: registrable, subdomain: subdomain, suffix: suffix);
}

/// Parse and normalize a URL, extracting structural features.
///
/// Normalization rules (must match the backend):
///   * scheme and host lowercased, trailing dot stripped
///   * default ports removed, fragment dropped
///   * tracking query params dropped
///   * path preserved verbatim
///
/// Throws [InvalidUrlException] for anything that is not a scannable http(s) URL.
ParsedUrl parseUrl(String raw) {
  var candidate = raw.trim();
  if (candidate.isEmpty) {
    throw const InvalidUrlException('URL is empty.');
  }
  if (candidate.length > 2048) {
    throw const InvalidUrlException('URL exceeds 2048 characters.');
  }

  // Users paste "gcash.com/login" constantly. Assume https.
  if (!candidate.contains('://')) {
    candidate = 'https://${candidate.replaceFirst(RegExp(r'^/+'), '')}';
  }

  final uri = Uri.tryParse(candidate);
  if (uri == null) {
    throw const InvalidUrlException('Malformed URL.');
  }

  final scheme = uri.scheme.toLowerCase();
  if (!_allowedSchemes.contains(scheme)) {
    throw InvalidUrlException(
      "Unsupported scheme '$scheme'. Only http and https are scanned.",
    );
  }

  var host = uri.host.toLowerCase();
  while (host.endsWith('.')) {
    host = host.substring(0, host.length - 1);
  }
  if (host.isEmpty) {
    throw const InvalidUrlException('URL has no hostname.');
  }

  final hasUserInfo = uri.userInfo.isNotEmpty;
  // Uri normalizes away the '@' trick, so check the raw authority.
  final authority = _rawAuthority(candidate);
  final hasAtInAuthority = authority.contains('@');

  // Reject parameter smuggling. Browsers rewrite '\' to '/' before parsing
  // (WHATWG URL), so `https://evil.example\@gcash.com/login` navigates to
  // evil.example while a naive parser reports gcash.com. The backend refuses
  // these; if the phone did not, the two engines would disagree about the
  // single most dangerous class of URL.
  if (authority.contains('\\')) {
    throw const InvalidUrlException('URL authority contains a backslash.');
  }
  final authorityHost = _authorityHost(authority);
  if (authorityHost.contains('%')) {
    throw const InvalidUrlException('Hostname contains percent-encoded characters.');
  }
  if (!_hostRe.hasMatch(authorityHost)) {
    throw const InvalidUrlException('Hostname contains invalid characters.');
  }
  // A disagreement between the two views of the authority means the URL means
  // different things to different parsers: refuse to guess.
  if (authorityHost != host) {
    throw const InvalidUrlException('URL authority is ambiguous and was rejected.');
  }

  final split = splitHost(host);
  final isIp = isIpLiteral(host);
  final isPunycode = host.contains('xn--');
  final isShortener = kShorteners.contains(split.registrable) ||
      kShorteners.contains(host);

  var port = uri.hasPort ? uri.port : null;
  if (port != null && port == _defaultPorts[scheme]) {
    port = null;
  }

  final cleanQuery = _cleanQuery(uri.query);
  final path = uri.path.isEmpty ? '/' : uri.path;

  final buffer = StringBuffer('$scheme://$host');
  if (port != null) buffer.write(':$port');
  buffer.write(path);
  if (cleanQuery.isNotEmpty) buffer.write('?$cleanQuery');

  final registrable = split.registrable;
  final entropyLabel = registrable.contains('.')
      ? registrable.split('.').first
      : registrable;
  final digits = registrable.split('').where((c) => '0123456789'.contains(c)).length;

  return ParsedUrl(
    original: raw,
    normalized: buffer.toString(),
    scheme: scheme,
    host: host,
    registrableDomain: registrable,
    subdomain: split.subdomain,
    suffix: split.suffix,
    path: path,
    query: cleanQuery,
    port: port,
    isIpHost: isIp,
    isPunycode: isPunycode,
    isShortener: isShortener,
    hasUserInfo: hasUserInfo,
    hasAtInAuthority: hasAtInAuthority,
    urlLength: buffer.length,
    subdomainDepth:
        split.subdomain.isEmpty ? 0 : split.subdomain.split('.').length,
    domainEntropy: double.parse(shannonEntropy(entropyLabel).toStringAsFixed(3)),
    digitRatio: registrable.isEmpty
        ? 0
        : double.parse((digits / registrable.length).toStringAsFixed(3)),
    hyphenCount: '-'.allMatches(registrable).length,
  );
}

/// Extract the raw authority (userinfo@host:port) from a URL string.
String _rawAuthority(String url) {
  final schemeEnd = url.indexOf('://');
  if (schemeEnd < 0) return '';
  final rest = url.substring(schemeEnd + 3);
  // Backslash is NOT a terminator: browsers treat it as '/', so stopping here
  // would hide it from the smuggling check below.
  final end = rest.indexOf(RegExp(r'[/?#]'));
  return end < 0 ? rest : rest.substring(0, end);
}

/// The host a browser would derive from a raw authority.
///
/// Browsers normalise '\' to '/' before parsing, then take the text after the
/// last '@'. Kept deliberately simple and independent of `Uri` so the
/// comparison in [parseUrl] catches parser disagreements rather than agreeing
/// with itself.
String _authorityHost(String authority) {
  final normalised = authority.replaceAll('\\', '/');
  final afterUserinfo = normalised.contains('@')
      ? normalised.substring(normalised.lastIndexOf('@') + 1)
      : normalised;
  if (afterUserinfo.startsWith('[')) {
    // IPv6 literal: Uri reports the host unbracketed (`::1`), so unbracket for
    // the comparison. Keep the brackets out of `_hostRe`'s optional group.
    return afterUserinfo
        .split(']')
        .first
        .replaceFirst('[', '')
        .toLowerCase();
  }
  final host = afterUserinfo.contains(':')
      ? afterUserinfo.substring(0, afterUserinfo.indexOf(':'))
      : afterUserinfo;
  var lowered = host.toLowerCase();
  while (lowered.endsWith('.')) {
    lowered = lowered.substring(0, lowered.length - 1);
  }
  return lowered;
}

String _cleanQuery(String query) {
  if (query.isEmpty) return '';
  final kept = <String>[];
  for (final pair in query.split('&')) {
    if (pair.isEmpty) continue;
    final key = pair.split('=').first.toLowerCase();
    if (_trackingParams.contains(key)) continue;
    kept.add(pair);
  }
  return kept.join('&');
}

/// Extract candidate URLs from a blob of text.
///
/// This is what the Android notification listener and the paste box use. It
/// runs entirely on device; the surrounding text is never transmitted.
List<String> extractUrls(String text) {
  if (text.isEmpty) return const [];

  final pattern = RegExp(
    r'''(?:https?://|www\.)[^\s<>"'`]+'''
    r'''|(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}'''
    r'''(?:/[^\s<>"'`]*)?''',
    caseSensitive: false,
  );

  final found = <String>[];
  for (final match in pattern.allMatches(text)) {
    var value = match.group(0) ?? '';
    // Trim trailing punctuation that belongs to the sentence, not the URL.
    value = value.replaceFirst(RegExp(r'[.,;:!?)\]}"' "'" r']+$'), '');
    if (value.isEmpty) continue;
    if (!found.contains(value)) found.add(value);
  }
  return found;
}

/// True when the host label looks like a valid DNS label (used to reject
/// nonsense before spending time on it).
bool isValidHostLabel(String label) =>
    label.isNotEmpty && _hostLabelRe.hasMatch(label.toLowerCase());
