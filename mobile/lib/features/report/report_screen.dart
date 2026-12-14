import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:url_launcher/url_launcher.dart';

import '../../core/providers.dart';
import '../../core/theme.dart';
import '../../data/api_client.dart';
import '../../l10n/app_strings.dart';

/// Report a scam, and get help from the NTC.
///
/// The NTC path is deliberately first-class, not a footnote. Reporting to the
/// regulator is what actually gets numbers blocked, and most users do not know
/// 1555 exists.
class ReportScreen extends ConsumerStatefulWidget {
  const ReportScreen({super.key, this.prefilledUrl});

  final String? prefilledUrl;

  @override
  ConsumerState<ReportScreen> createState() => _ReportScreenState();
}

class _ReportScreenState extends ConsumerState<ReportScreen> {
  late final TextEditingController _urlController;
  final _senderController = TextEditingController();
  final _noteController = TextEditingController();

  String _category = 'smishing';
  bool _submitting = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _urlController = TextEditingController(text: widget.prefilledUrl ?? '');
  }

  @override
  void dispose() {
    _urlController.dispose();
    _senderController.dispose();
    _noteController.dispose();
    super.dispose();
  }

  List<(String, String)> _categories(AppStrings s) => [
        ('smishing', s.categorySmishing),
        ('phishing', s.categoryPhishing),
        ('quishing', s.categoryQuishing),
        ('vishing', s.categoryVishing),
        ('investment_scam', s.categoryInvestment),
        ('other', s.categoryOther),
      ];

  /// The URL field can also take a bare `gcash.com/login`; we only reject an
  /// explicit non-http(s) scheme or input with no host.
  bool _looksLikeScannableUrl(String url) {
    final normalized = url.contains('://') ? url : 'https://$url';
    final uri = Uri.tryParse(normalized);
    if (uri == null) return false;
    return (uri.scheme == 'http' || uri.scheme == 'https') && uri.host.isNotEmpty;
  }

  void _clearError() {
    if (_error != null) setState(() => _error = null);
  }

  Future<void> _submit(AppStrings strings) async {
    final url = _urlController.text.trim();
    final sender = _senderController.text.trim();

    if (url.isEmpty && sender.isEmpty) {
      setState(() => _error = strings.errorNeedTarget);
      return;
    }

    if (url.isNotEmpty && !_looksLikeScannableUrl(url)) {
      setState(() => _error = strings.errorInvalidUrl);
      return;
    }

    setState(() {
      _submitting = true;
      _error = null;
    });

    try {
      final response = await ref.read(apiClientProvider).report(
            url: url.isEmpty ? null : url,
            senderId: sender.isEmpty ? null : sender,
            category: _category,
            description: _noteController.text.trim().isEmpty
                ? null
                : _noteController.text.trim(),
          );

      if (!mounted) return;
      setState(() => _submitting = false);

      await showDialog<void>(
        context: context,
        builder: (ctx) => AlertDialog(
          icon: Icon(Icons.check_circle,
              color: AppTheme.signals(context).safe, size: 40),
          title: Text(strings.reportSentTitle),
          content: Text(response.message),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: Text(strings.close),
            ),
          ],
        ),
      );

      if (mounted) Navigator.of(context).pop();
    } on ApiException catch (e) {
      if (!mounted) return;
      setState(() {
        _submitting = false;
        _error = e.message;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final strings = AppStrings.of(context);

    return Scaffold(
      appBar: AppBar(title: Text(strings.reportTitle)),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: [
          _NtcCard(strings: strings),
          const SizedBox(height: 24),
          Text(
            strings.reportToSafeLink,
            style: Theme.of(context).textTheme.titleMedium,
          ),
          const SizedBox(height: 4),
          Text(
            strings.reportIntro,
            style: TextStyle(
              fontSize: 14,
              color: Theme.of(context).colorScheme.onSurfaceVariant,
              height: 1.4,
            ),
          ),
          const SizedBox(height: 16),
          TextField(
            controller: _urlController,
            keyboardType: TextInputType.url,
            onChanged: (_) => _clearError(),
            decoration: InputDecoration(
              labelText: strings.fieldUrl,
              hintText: strings.fieldUrlHint,
            ),
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _senderController,
            onChanged: (_) => _clearError(),
            decoration: InputDecoration(
              labelText: strings.fieldSender,
              hintText: strings.fieldSenderHint,
            ),
          ),
          const SizedBox(height: 16),
          Text(
            strings.fieldCategory,
            style: const TextStyle(fontWeight: FontWeight.w700, fontSize: 14),
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              for (final (value, label) in _categories(strings))
                ChoiceChip(
                  label: Text(label),
                  selected: _category == value,
                  onSelected: (_) => setState(() => _category = value),
                ),
            ],
          ),
          const SizedBox(height: 12),
          TextField(
            controller: _noteController,
            maxLines: 3,
            maxLength: 500,
            decoration: InputDecoration(
              labelText: strings.fieldNote,
              alignLabelWithHint: true,
            ),
          ),
          if (_error != null) ...[
            const SizedBox(height: 8),
            Text(
              _error!,
              style: TextStyle(
                color: AppTheme.signals(context).dangerous,
                fontSize: 14,
              ),
            ),
          ],
          const SizedBox(height: 16),
          FilledButton.icon(
            onPressed: _submitting ? null : () => _submit(strings),
            icon: _submitting
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: Colors.white,
                    ),
                  )
                : const Icon(Icons.send),
            label: Text(_submitting ? strings.sending : strings.sendReport),
          ),
        ],
      ),
    );
  }
}

/// The NTC shortcut. Forwarding to 7726 and calling 1555 are the two actions
/// that actually get a number investigated.
class _NtcCard extends StatelessWidget {
  const _NtcCard({required this.strings});

  final AppStrings strings;

  @override
  Widget build(BuildContext context) {
    final suspicious = AppTheme.signals(context).suspicious;
    return Container(
      padding: const EdgeInsets.all(16),
      decoration: BoxDecoration(
        color: suspicious.withValues(alpha: 0.08),
        borderRadius: BorderRadius.circular(AppTheme.radiusCard),
        border: Border.all(color: suspicious.withValues(alpha: 0.35)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(Icons.support_agent, color: suspicious, size: 22),
              const SizedBox(width: 10),
              Text(
                strings.ntcCardTitle,
                style: TextStyle(
                  fontWeight: FontWeight.w700,
                  fontSize: 16,
                  color: suspicious,
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            strings.ntcCardBody,
            style: const TextStyle(fontSize: 14, height: 1.45),
          ),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: OutlinedButton.icon(
                  onPressed: () => _copy(context, '7726'),
                  icon: const Icon(Icons.copy, size: 18),
                  label: Text(strings.copy7726),
                ),
              ),
              const SizedBox(width: 10),
              Expanded(
                child: FilledButton.icon(
                  onPressed: () => _call(context, '1555'),
                  icon: const Icon(Icons.call, size: 18),
                  label: Text(strings.call1555),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }

  Future<void> _copy(BuildContext context, String value) async {
    final strings = AppStrings.of(context);
    await Clipboard.setData(ClipboardData(text: value));
    if (!context.mounted) return;
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(content: Text(strings.copied(value))),
    );
  }

  Future<void> _call(BuildContext context, String number) async {
    final uri = Uri.parse('tel:$number');
    if (await canLaunchUrl(uri)) {
      await launchUrl(uri);
    } else if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(content: Text(strings.dialNumber(number))),
      );
    }
  }
}
