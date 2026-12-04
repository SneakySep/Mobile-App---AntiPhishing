import 'package:flutter/material.dart';
import 'package:safelink_detection/safelink_detection.dart';

/// Signal colour for the current brightness.
///
/// Deep, white-text-safe colours in light mode; brighter accents in dark mode
/// where the surrounding surface is dark. The hero gets its own pair so a
/// full-bleed banner keeps white text against either surface.
@immutable
class SignalColors extends ThemeExtension<SignalColors> {
  const SignalColors({
    required this.safe,
    required this.suspicious,
    required this.dangerous,
    required this.neutral,
    required this.heroSafe,
    required this.heroSuspicious,
    required this.heroDangerous,
  });

  final Color safe;
  final Color suspicious;
  final Color dangerous;
  final Color neutral;
  final Color heroSafe;
  final Color heroSuspicious;
  final Color heroDangerous;

  static const light = SignalColors(
    safe: Color(0xFF0E7A5F),
    suspicious: Color(0xFFB45309),
    dangerous: Color(0xFFC1121F),
    neutral: Color(0xFF4A5568),
    heroSafe: Color(0xFF0E7A5F),
    heroSuspicious: Color(0xFFB45309),
    heroDangerous: Color(0xFFC1121F),
  );

  static const dark = SignalColors(
    safe: Color(0xFF3DDC97),
    suspicious: Color(0xFFF0B25A),
    dangerous: Color(0xFFFF6B6B),
    neutral: Color(0xFFA6B0C0),
    heroSafe: Color(0xFF0B4A39),
    heroSuspicious: Color(0xFF5C2F06),
    heroDangerous: Color(0xFF7A0E13),
  );

  @override
  SignalColors copyWith({
    Color? safe,
    Color? suspicious,
    Color? dangerous,
    Color? neutral,
    Color? heroSafe,
    Color? heroSuspicious,
    Color? heroDangerous,
  }) {
    return SignalColors(
      safe: safe ?? this.safe,
      suspicious: suspicious ?? this.suspicious,
      dangerous: dangerous ?? this.dangerous,
      neutral: neutral ?? this.neutral,
      heroSafe: heroSafe ?? this.heroSafe,
      heroSuspicious: heroSuspicious ?? this.heroSuspicious,
      heroDangerous: heroDangerous ?? this.heroDangerous,
    );
  }

  @override
  SignalColors lerp(ThemeExtension<SignalColors>? other, double t) {
    if (other is! SignalColors) return this;
    return SignalColors(
      safe: Color.lerp(safe, other.safe, t)!,
      suspicious: Color.lerp(suspicious, other.suspicious, t)!,
      dangerous: Color.lerp(dangerous, other.dangerous, t)!,
      neutral: Color.lerp(neutral, other.neutral, t)!,
      heroSafe: Color.lerp(heroSafe, other.heroSafe, t)!,
      heroSuspicious: Color.lerp(heroSuspicious, other.heroSuspicious, t)!,
      heroDangerous: Color.lerp(heroDangerous, other.heroDangerous, t)!,
    );
  }
}

/// Visual language for SafeLink PH — "emergency sign, not app card".
///
/// The verdict is the product. It gets flat, high-contrast signal colour and
/// the big type a person reads at a glance under stress; everything around it
/// stays quiet. Atkinson Hyperlegible is bundled (not fetched) because this is
/// an offline privacy app.
abstract final class AppTheme {
  static const Color primary = Color(0xFF12305A);

  // --- shape scale, by role ---
  static const double radiusSmall = 12;
  static const double radiusCard = 20;
  static const double radiusSheet = 28;
  static const double radiusChip = 999;

  static const String fontFamily = 'AtkinsonHyperlegible';

  static ThemeData light() {
    final scheme = ColorScheme.fromSeed(
      seedColor: primary,
      brightness: Brightness.light,
    ).copyWith(
      primary: primary,
      onPrimary: Colors.white,
      surface: Colors.white,
      onSurface: const Color(0xFF10161F),
      onSurfaceVariant: const Color(0xFF4A5568),
      outlineVariant: const Color(0xFFD7DBE2),
    );
    return _build(scheme, const Color(0xFFF5F6F8), SignalColors.light);
  }

  static ThemeData dark() {
    final scheme = ColorScheme.fromSeed(
      seedColor: primary,
      brightness: Brightness.dark,
    ).copyWith(
      primary: const Color(0xFF6C9BFF),
      onPrimary: const Color(0xFF0B0E13),
      surface: const Color(0xFF171C24),
      onSurface: const Color(0xFFE8ECF3),
      onSurfaceVariant: const Color(0xFFA6B0C0),
      outlineVariant: const Color(0xFF2A3340),
    );
    return _build(scheme, const Color(0xFF0E1116), SignalColors.dark);
  }

  static ThemeData _build(
    ColorScheme scheme,
    Color background,
    SignalColors signals,
  ) {
    final base = ThemeData(
      useMaterial3: true,
      colorScheme: scheme,
      fontFamily: fontFamily,
      scaffoldBackgroundColor: background,
      extensions: [signals],
    );

    return base.copyWith(
      textTheme: _textTheme(base.textTheme, scheme),
      appBarTheme: AppBarTheme(
        backgroundColor: background,
        surfaceTintColor: Colors.transparent,
        elevation: 0,
        centerTitle: false,
        titleTextStyle: TextStyle(
          color: scheme.onSurface,
          fontSize: 21,
          fontWeight: FontWeight.w700,
          fontFamily: fontFamily,
        ),
      ),
      cardTheme: CardThemeData(
        elevation: 0,
        color: scheme.surface,
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(radiusCard),
          side: BorderSide(color: scheme.outlineVariant),
        ),
      ),
      inputDecorationTheme: InputDecorationTheme(
        filled: true,
        fillColor: scheme.surface,
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(radiusSmall),
          borderSide: BorderSide(color: scheme.outlineVariant),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(radiusSmall),
          borderSide: BorderSide(color: scheme.outlineVariant),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(radiusSmall),
          borderSide: BorderSide(color: scheme.primary, width: 2),
        ),
      ),
      filledButtonTheme: FilledButtonThemeData(
        style: FilledButton.styleFrom(
          backgroundColor: scheme.primary,
          foregroundColor: scheme.onPrimary,
          minimumSize: const Size.fromHeight(54),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(radiusSmall),
          ),
          textStyle: const TextStyle(
            fontSize: 16,
            fontWeight: FontWeight.w700,
            fontFamily: fontFamily,
          ),
        ),
      ),
      outlinedButtonTheme: OutlinedButtonThemeData(
        style: OutlinedButton.styleFrom(
          foregroundColor: scheme.onSurface,
          minimumSize: const Size.fromHeight(52),
          side: BorderSide(color: scheme.outlineVariant),
          shape: RoundedRectangleBorder(
            borderRadius: BorderRadius.circular(radiusSmall),
          ),
          textStyle: const TextStyle(
            fontSize: 15,
            fontWeight: FontWeight.w600,
            fontFamily: fontFamily,
          ),
        ),
      ),
      textButtonTheme: TextButtonThemeData(
        style: TextButton.styleFrom(
          foregroundColor: scheme.primary,
          textStyle: const TextStyle(
            fontSize: 15,
            fontWeight: FontWeight.w600,
            fontFamily: fontFamily,
          ),
        ),
      ),
      chipTheme: base.chipTheme.copyWith(
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(radiusChip),
        ),
        labelStyle: const TextStyle(
          fontSize: 14,
          fontWeight: FontWeight.w600,
          fontFamily: fontFamily,
        ),
      ),
    );
  }

  static TextTheme _textTheme(TextTheme base, ColorScheme scheme) {
    return base.copyWith(
      headlineMedium: TextStyle(
        fontSize: 34,
        fontWeight: FontWeight.w700,
        height: 1.1,
        color: scheme.onSurface,
      ),
      headlineSmall: TextStyle(
        fontSize: 26,
        fontWeight: FontWeight.w700,
        height: 1.15,
        color: scheme.onSurface,
      ),
      titleLarge: TextStyle(
        fontSize: 20,
        fontWeight: FontWeight.w700,
        color: scheme.onSurface,
      ),
      titleMedium: TextStyle(
        fontSize: 17,
        fontWeight: FontWeight.w700,
        color: scheme.onSurface,
      ),
      bodyLarge: TextStyle(fontSize: 16, height: 1.45, color: scheme.onSurface),
      bodyMedium: TextStyle(fontSize: 15, height: 1.45, color: scheme.onSurface),
      bodySmall: TextStyle(
        fontSize: 14,
        height: 1.4,
        color: scheme.onSurfaceVariant,
      ),
      labelLarge: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
    );
  }

  static SignalColors signals(BuildContext context) =>
      Theme.of(context).extension<SignalColors>() ?? SignalColors.light;

  /// Accent colour for a verdict: chip dots, labels and rails.
  static Color forVerdict(BuildContext context, Verdict verdict) {
    final s = signals(context);
    return switch (verdict) {
      Verdict.safe => s.safe,
      Verdict.suspicious => s.suspicious,
      Verdict.dangerous => s.dangerous,
    };
  }

  /// Flat background for the full-bleed verdict hero (white text on top).
  static Color heroForVerdict(BuildContext context, Verdict verdict) {
    final s = signals(context);
    return switch (verdict) {
      Verdict.safe => s.heroSafe,
      Verdict.suspicious => s.heroSuspicious,
      Verdict.dangerous => s.heroDangerous,
    };
  }

  static Color forSeverity(BuildContext context, Severity severity) {
    final s = signals(context);
    return switch (severity) {
      Severity.info => s.safe,
      Severity.low => s.neutral,
      Severity.medium => s.suspicious,
      Severity.high => s.suspicious,
      Severity.critical => s.dangerous,
    };
  }

  static IconData iconForVerdict(Verdict verdict) => switch (verdict) {
        Verdict.safe => Icons.verified_user_outlined,
        Verdict.suspicious => Icons.report_problem_outlined,
        Verdict.dangerous => Icons.gpp_bad_outlined,
      };
}
