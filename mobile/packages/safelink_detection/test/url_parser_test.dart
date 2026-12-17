import 'package:safelink_detection/safelink_detection.dart';
import 'package:test/test.dart';

void main() {
  group('splitHost — public suffix handling', () {
    test('simple domain', () {
      final r = splitHost('gcash.com');
      expect(r.registrable, 'gcash.com');
      expect(r.subdomain, '');
      expect(r.suffix, 'com');
    });

    test('com.ph keeps three labels', () {
      // The critical case: if this returned 'com.ph', then evil.com.ph would
      // share a registrable domain with BDO and inherit its allowlist trust.
      final r = splitHost('www.bdo.com.ph');
      expect(r.registrable, 'bdo.com.ph');
      expect(r.subdomain, 'www');
      expect(r.suffix, 'com.ph');
    });

    test('gov.ph keeps three labels', () {
      final r = splitHost('sss.gov.ph');
      expect(r.registrable, 'sss.gov.ph');
      expect(r.suffix, 'gov.ph');
    });

    test('brand in subdomain of foreign domain', () {
      final r = splitHost('gcash.com.verify-login.xyz');
      expect(r.registrable, 'verify-login.xyz');
      expect(r.subdomain, 'gcash.com');
      expect(r.suffix, 'xyz');
    });

    test('deep subdomain chain', () {
      final r = splitHost('a.b.c.gcash.com');
      expect(r.registrable, 'gcash.com');
      expect(r.subdomain, 'a.b.c');
    });

    test('co.uk', () {
      final r = splitHost('www.example.co.uk');
      expect(r.registrable, 'example.co.uk');
      expect(r.suffix, 'co.uk');
    });

    test('single label host', () {
      final r = splitHost('localhost');
      expect(r.registrable, 'localhost');
    });

    test('host that is only a suffix', () {
      final r = splitHost('com.ph');
      expect(r.registrable, 'com.ph');
      expect(r.subdomain, '');
    });
  });

  group('parseUrl — normalization', () {
    test('lowercases scheme and host', () {
      final p = parseUrl('HTTPS://GCash.COM/Login');
      expect(p.scheme, 'https');
      expect(p.host, 'gcash.com');
      expect(p.registrableDomain, 'gcash.com');
    });

    test('bare domain gets https', () {
      final p = parseUrl('gcash.com/login');
      expect(p.normalized, startsWith('https://gcash.com'));
    });

    test('strips trailing dot', () {
      expect(parseUrl('https://gcash.com./x').host, 'gcash.com');
    });

    test('drops fragment', () {
      expect(parseUrl('https://gcash.com/a#s').normalized, isNot(contains('#')));
    });

    test('drops tracking params but keeps real ones', () {
      final p = parseUrl('https://shopee.ph/i?utm_source=fb&id=99&fbclid=x');
      expect(p.query, isNot(contains('utm_source')));
      expect(p.query, isNot(contains('fbclid')));
      expect(p.query, contains('id=99'));
    });

    test('removes default ports', () {
      expect(parseUrl('https://gcash.com:443/a').port, isNull);
      expect(parseUrl('http://gcash.com:80/a').port, isNull);
    });

    test('keeps non-standard port', () {
      final p = parseUrl('https://gcash.com:8443/a');
      expect(p.port, 8443);
      expect(p.normalized, contains(':8443'));
    });

    test('rejects javascript scheme', () {
      expect(() => parseUrl('javascript:alert(1)'),
          throwsA(isA<InvalidUrlException>()));
    });

    test('rejects file scheme', () {
      expect(() => parseUrl('file:///etc/passwd'),
          throwsA(isA<InvalidUrlException>()));
    });

    test('rejects empty', () {
      expect(() => parseUrl('   '), throwsA(isA<InvalidUrlException>()));
    });

    test('rejects oversized url', () {
      expect(() => parseUrl('https://gcash.com/${'a' * 3000}'),
          throwsA(isA<InvalidUrlException>()));
    });

    // Regression: the backend used to turn `https://evil.example\@gcash.com`
    // into a trusted `gcash.com` URL. Both engines must now refuse it, or the
    // phone and the cloud disagree about the most dangerous URL class.
    test('rejects backslash in authority', () {
      expect(() => parseUrl(r'https://evil.example\@gcash.com/login'),
          throwsA(isA<InvalidUrlException>()));
      expect(() => parseUrl(r'https://gcash.com\evil.xyz/login'),
          throwsA(isA<InvalidUrlException>()));
    });

    test('rejects percent-encoded host chars', () {
      expect(() => parseUrl('https://gcash.com%2eevil.xyz/login'),
          throwsA(isA<InvalidUrlException>()));
      expect(() => parseUrl('https://gcash.com%2F.evil.xyz/login'),
          throwsA(isA<InvalidUrlException>()));
    });

    test('plain userinfo stays analyzable', () {
      final p = parseUrl('https://gcash.com@evil.xyz/login');
      expect(p.hasAtInAuthority, isTrue);
      expect(p.registrableDomain, 'evil.xyz');
    });
  });

  group('parseUrl — structural features', () {
    test('detects ipv4 host', () {
      expect(parseUrl('http://192.168.1.1/login').isIpHost, isTrue);
    });

    test('detects ipv6 host', () {
      expect(parseUrl('http://[::1]/login').isIpHost, isTrue);
    });

    // Browsers resolve these to an address; a naive dotted-quad check does not,
    // which let them skip the IP-literal signal entirely.
    test('detects non-dotted numeric ipv4 spellings', () {
      for (final host in [
        '2130706433',
        '0x7f000001',
        '0177.0.0.1',
        '127.1',
      ]) {
        expect(parseUrl('http://$host/admin').isIpHost, isTrue,
            reason: '$host must be treated as an IP literal');
      }
    });

    test('ordinary hosts are not ip literals', () {
      expect(parseUrl('http://example.com/x').isIpHost, isFalse);
      expect(parseUrl('http://999.1.1.1/x').isIpHost, isFalse);
    });

    test('detects punycode', () {
      expect(parseUrl('https://xn--gcsh-9qa.com/x').isPunycode, isTrue);
    });

    test('detects @ in authority', () {
      final p = parseUrl('https://gcash.com@evil.xyz/login');
      expect(p.hasAtInAuthority, isTrue);
      expect(p.registrableDomain, 'evil.xyz');
    });

    test('detects shortener', () {
      expect(parseUrl('https://bit.ly/3xYzAbC').isShortener, isTrue);
      expect(parseUrl('https://tinyurl.com/abc').isShortener, isTrue);
      expect(parseUrl('https://gcash.com/x').isShortener, isFalse);
    });

    test('entropy is high for a random label', () {
      expect(parseUrl('https://xk3j9f2m8q1z7.com/x').domainEntropy,
          greaterThan(3.0));
    });
  });

  group('extractUrls', () {
    test('extracts multiple urls from a message', () {
      final urls = extractUrls(
        'Your GCash account is suspended. Verify at '
        'https://gcash-verify.xyz/login or call 1555. '
        'Also see www.bdo.com.ph',
      );
      expect(urls, contains('https://gcash-verify.xyz/login'));
      expect(urls, contains('www.bdo.com.ph'));
    });

    test('strips trailing punctuation', () {
      expect(extractUrls('Click: https://evil.xyz/login.'),
          equals(['https://evil.xyz/login']));
    });

    test('ignores plain words', () {
      expect(extractUrls('Hello po, kamusta na?'), isEmpty);
    });

    test('handles empty input', () {
      expect(extractUrls(''), isEmpty);
    });
  });

  group('brand matcher', () {
    test('catches direct brand in label', () {
      expect(looksLikeBrand('gcash-login'), 'gcash');
      expect(looksLikeBrand('bdo-secure'), 'bdo');
    });

    test('catches leetspeak substitution', () {
      expect(looksLikeBrand('gc4sh'), 'gcash');
    });

    test('catches one-char typo on long brands', () {
      expect(looksLikeBrand('gcsh'), 'gcash');
      expect(looksLikeBrand('gcas'), 'gcash');
    });

    test('does not flag ordinary short words', () {
      // 'bit' is two edits from 'jnt'. This was a real false positive.
      expect(looksLikeBrand('bit'), isNull);
      expect(looksLikeBrand('abc'), isNull);
      expect(looksLikeBrand('shop'), isNull);
    });

    test('does not flag unrelated domains', () {
      expect(looksLikeBrand('jollibee'), isNull);
      expect(looksLikeBrand('wordpress'), isNull);
    });

    test('allowlist lookup trusts subdomains of verified domains', () {
      expect(allowlistEntryFor('gcash.com'), isNotNull);
      expect(allowlistEntryFor('accounts.gcash.com'), isNotNull);
      expect(allowlistEntryFor('www.gov.ph'), isNotNull);
      expect(allowlistEntryFor('bdo.com.ph'), isNotNull);
      expect(allowlistEntryFor('www.bdo.com.ph'), isNotNull);
    });

    test('allowlist lookup does not trust foreign domains', () {
      expect(allowlistEntryFor('verify-login.xyz'), isNull);
      expect(allowlistEntryFor('gcash.com.evil.xyz'), isNull);
      expect(allowlistEntryFor('notgcash.com'), isNull);
      expect(allowlistEntryFor('gcash.com.evil.com'), isNull);
    });

    test('hosts under a government suffix are trusted by design', () {
      // Registration under gov.ph is government-controlled, so a host there
      // cannot be squatted the way evil.com.ph can. Same trust model as
      // accounts.gcash.com. Subdomain takeover is a separate threat, covered by
      // the threat-intel signals that can still override the allowlist.
      expect(allowlistEntryFor('evil.gov.ph'), isNotNull);
    });
  });

  group('urgency', () {
    test('finds taglish phrases', () {
      final hits = findUrgencyPhrases('Na-suspend po ang account, mag-verify na');
      expect(hits, isNotEmpty);
    });

    test('classifies taglish', () {
      expect(isTaglish(['na-suspend']), isTrue);
      expect(isTaglish(['mag-verify']), isTrue);
      expect(isTaglish(['delivery failed']), isFalse);
    });

    test('returns null when nothing found', () {
      expect(analyzeUrgency('Good morning po'), isNull);
    });
  });
}
