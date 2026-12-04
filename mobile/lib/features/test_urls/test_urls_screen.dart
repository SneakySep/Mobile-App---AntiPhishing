import 'package:flutter/material.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:safelink_detection/safelink_detection.dart';

import '../../core/providers.dart';
import '../../core/theme.dart';
import '../../data/models/scan_source.dart';
import '../../data/test_url_fixture.dart';
import '../scan/scan_result_sheet.dart';

/// A developer picker over the bundled test-URL fixture.
///
/// Built for exercising the UI on a real device: tap a case, see the verdict the
/// engines produce, and compare it against what the fixture asserts. It also
/// flags drift, so a weight change that breaks a pinned case is visible here
/// rather than only in CI.
class TestUrlsScreen extends ConsumerStatefulWidget {
  const TestUrlsScreen({super.key});

  @override
  ConsumerState<TestUrlsScreen> createState() => _TestUrlsScreenState();
}

class _TestUrlsScreenState extends ConsumerState<TestUrlsScreen> {
  late Future<List<TestUrlGroup>> _groups;
  bool _onlyDrift = false;

  @override
  void initState() {
    super.initState();
    _groups = loadTestUrlGroups();
  }

  Future<void> _run(TestUrlCase testCase) async {
    final controller = ref.read(scanControllerProvider.notifier);

    if (testCase.isMessage) {
      await controller.scanText(testCase.url, source: ScanSource.manual);
    } else {
      await controller.scanUrl(testCase.url, source: ScanSource.manual);
    }

    await ref.read(historyProvider.notifier).refresh();

    final outcome = ref.read(scanControllerProvider);
    if (outcome == null || !mounted) return;

    await showScanResultSheet(context, outcome);
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Test URLs'),
        actions: [
          IconButton(
            tooltip: _onlyDrift ? 'Show all cases' : 'Show only drift',
            icon: Icon(
              _onlyDrift ? Icons.filter_alt : Icons.filter_alt_outlined,
            ),
            onPressed: () => setState(() => _onlyDrift = !_onlyDrift),
          ),
        ],
      ),
      body: FutureBuilder<List<TestUrlGroup>>(
        future: _groups,
        builder: (context, snapshot) {
          if (snapshot.connectionState == ConnectionState.waiting) {
            return const Center(child: CircularProgressIndicator());
          }

          final groups = snapshot.data ?? const <TestUrlGroup>[];
          if (groups.isEmpty) {
            return const Center(
              child: Padding(
                padding: EdgeInsets.all(32),
                child: Text(
                  'No test fixture found. Expected assets/test_urls.json.',
                  textAlign: TextAlign.center,
                ),
              ),
            );
          }

          final engine = ref.watch(detectionEngineProvider);

          return ListView(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 32),
            children: [
              Text(
                'Tap a case to run it through the same controller the app uses. '
                'The badge shows what the fixture expects; a red dot means the '
                'engine now disagrees.',
                style: TextStyle(
                  fontSize: 12,
                  height: 1.45,
                  color: Colors.black.withValues(alpha: 0.6),
                ),
              ),
              const SizedBox(height: 16),
              for (final group in groups) ..._buildGroup(group, engine),
            ],
          );
        },
      ),
    );
  }

  List<Widget> _buildGroup(TestUrlGroup group, DetectionEngine engine) {
    final cases = _onlyDrift
        ? group.cases.where((c) => c.disagreesWith(engine)).toList()
        : group.cases;
    if (cases.isEmpty) return const [];

    return [
      Padding(
        padding: const EdgeInsets.only(bottom: 8, top: 8),
        child: Text(
          group.label.toUpperCase(),
          style: TextStyle(
            fontSize: 11,
            fontWeight: FontWeight.w700,
            letterSpacing: 0.8,
            color: Colors.black.withValues(alpha: 0.5),
          ),
        ),
      ),
      for (final testCase in cases) _TestUrlTile(
        testCase: testCase,
        drifted: testCase.disagreesWith(engine),
        onTap: () => _run(testCase),
      ),
      const SizedBox(height: 8),
    ];
  }
}

class _TestUrlTile extends StatelessWidget {
  const _TestUrlTile({
    required this.testCase,
    required this.drifted,
    required this.onTap,
  });

  final TestUrlCase testCase;
  final bool drifted;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) {
    final color = AppTheme.forVerdict(context, testCase.expected);

    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: InkWell(
        onTap: onTap,
        borderRadius: BorderRadius.circular(14),
        child: Container(
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(
            color: Colors.white,
            borderRadius: BorderRadius.circular(14),
            border: Border.all(
              color: drifted
                  ? AppTheme.signals(context).dangerous.withValues(alpha: 0.5)
                  : color.withValues(alpha: 0.25),
            ),
          ),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Icon(AppTheme.iconForVerdict(testCase.expected),
                  color: color, size: 20),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            testCase.label,
                            style: const TextStyle(
                              fontSize: 13,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                        if (drifted)
                          Padding(
                            padding: const EdgeInsets.only(left: 8),
                            child: Icon(
                              Icons.error_outline,
                              size: 16,
                              color: AppTheme.signals(context).dangerous,
                            ),
                          ),
                      ],
                    ),
                    const SizedBox(height: 3),
                    Text(
                      testCase.url,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontSize: 11,
                        fontFamily: 'monospace',
                        color: Colors.black.withValues(alpha: 0.6),
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      testCase.note,
                      style: TextStyle(
                        fontSize: 11,
                        height: 1.35,
                        color: Colors.black.withValues(alpha: 0.5),
                      ),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Text(
                testCase.expected.wire,
                style: TextStyle(
                  fontSize: 10,
                  fontWeight: FontWeight.w700,
                  color: color,
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
