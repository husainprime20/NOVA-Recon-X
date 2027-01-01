import 'package:flutter/material.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'services/nova_api.dart';

const _bg = Color(0xFF090B0D);
const _panel = Color(0xFF111519);
const _panelRaised = Color(0xFF171D22);
const _line = Color(0xFF273039);
const _silver = Color(0xFFD5DCE1);
const _muted = Color(0xFF84919B);
const _green = Color(0xFF72C6A0);
const _amber = Color(0xFFE0B36F);
const _red = Color(0xFFE47D7D);

void main() => runApp(const NovaReconApp());

class NovaReconApp extends StatelessWidget {
  const NovaReconApp({super.key});

  @override
  Widget build(BuildContext context) {
    final scheme = ColorScheme.fromSeed(
      seedColor: _silver,
      brightness: Brightness.dark,
      surface: _panel,
    );
    return MaterialApp(
      title: 'NOVA Recon X',
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        useMaterial3: true,
        brightness: Brightness.dark,
        colorScheme: scheme,
        scaffoldBackgroundColor: _bg,
        fontFamily: 'Bahnschrift',
        dividerColor: _line,
        inputDecorationTheme: InputDecorationTheme(
          filled: true,
          fillColor: _panelRaised,
          hintStyle: const TextStyle(color: _muted),
          labelStyle: const TextStyle(color: _muted),
          border: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: const BorderSide(color: _line),
          ),
          enabledBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: const BorderSide(color: _line),
          ),
          focusedBorder: OutlineInputBorder(
            borderRadius: BorderRadius.circular(10),
            borderSide: const BorderSide(color: _silver, width: 1.2),
          ),
        ),
      ),
      home: const NovaShell(),
    );
  }
}

class NovaShell extends StatefulWidget {
  const NovaShell({super.key});

  @override
  State<NovaShell> createState() => _NovaShellState();
}

class _NovaShellState extends State<NovaShell> {
  int _page = 0;
  String _baseUrl = 'http://127.0.0.1:8000';
  String _apiKey = '';
  bool _healthBusy = false;
  String? _apiStatus;
  String? _apiError;
  final List<Map<String, dynamic>> _assessments = [];
  Map<String, dynamic>? _selectedAssessment;

  @override
  void initState() {
    super.initState();
    _loadSettings();
  }

  Future<void> _loadSettings() async {
    final prefs = await SharedPreferences.getInstance();
    if (!mounted) return;
    setState(() => _baseUrl = prefs.getString('nova.api_url') ?? _baseUrl);
    _checkHealth();
  }

  NovaApi get _api => NovaApi(baseUrl: _baseUrl, apiKey: _apiKey);

  Future<void> _checkHealth() async {
    setState(() {
      _healthBusy = true;
      _apiError = null;
    });
    try {
      final result = await _api.health();
      if (!mounted) return;
      setState(() {
        _apiStatus = (result['status'] ?? 'available').toString();
        _apiError = null;
      });
    } catch (error) {
      if (!mounted) return;
      setState(() {
        _apiStatus = null;
        _apiError = error.toString();
      });
    } finally {
      if (mounted) setState(() => _healthBusy = false);
    }
  }

  Future<void> _saveConnection(String url, String key) async {
    final normalized = url.trim().replaceFirst(RegExp(r'/+$'), '');
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('nova.api_url', normalized);
    setState(() {
      _baseUrl = normalized;
      _apiKey = key.trim().isEmpty ? _apiKey : key.trim();
    });
    await _checkHealth();
  }

  Future<void> _launchAssessment(String target, String reference) async {
    final result = await _api.createAssessment(
      target: target,
      authorizationReference: reference,
    );
    if (!mounted) return;
    setState(() {
      _assessments.insert(0, result);
      _selectedAssessment = result;
      _page = 1;
    });
  }

  Future<void> _openAssessment(String id) async {
    try {
      final result = await _api.getAssessment(id);
      if (!mounted) return;
      setState(() {
        _selectedAssessment = result;
        final index = _assessments.indexWhere(
          (item) => item['assessment_id'] == id,
        );
        if (index >= 0) {
          _assessments[index] = result;
        } else {
          _assessments.insert(0, result);
        }
        _page = 1;
      });
    } catch (error) {
      if (!mounted) return;
      _snack(error.toString());
    }
  }

  void _snack(String message) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(message),
        backgroundColor: _panelRaised,
        behavior: SnackBarBehavior.floating,
      ),
    );
  }

  void _navigate(int index) {
    setState(() => _page = index);
  }

  @override
  Widget build(BuildContext context) {
    final width = MediaQuery.sizeOf(context).width;
    final desktop = width >= 920;
    final titles = ['Overview', 'Assessments', 'Findings', 'Connection'];
    final content = switch (_page) {
      0 => _OverviewPage(
          apiStatus: _apiStatus,
          apiError: _apiError,
          healthBusy: _healthBusy,
          assessments: _assessments,
          onRefresh: _checkHealth,
          onNew: _showNewAssessment,
          onOpen: _openAssessment,
          onNavigate: _navigate,
        ),
      1 => _AssessmentsPage(
          assessments: _assessments,
          selected: _selectedAssessment,
          onNew: _showNewAssessment,
          onOpen: _openAssessment,
        ),
      2 => _FindingsPage(assessments: _assessments),
      _ => _ConnectionPage(
          baseUrl: _baseUrl,
          apiKeyConfigured: _apiKey.isNotEmpty,
          apiStatus: _apiStatus,
          apiError: _apiError,
          busy: _healthBusy,
          onSave: _saveConnection,
          onCheck: _checkHealth,
        ),
    };

    return Scaffold(
      body: SafeArea(
        child: Row(
          children: [
            if (desktop) _Sidebar(selected: _page, onSelect: _navigate),
            Expanded(
              child: Column(
                children: [
                  _TopBar(
                    title: titles[_page],
                    apiOnline: _apiStatus != null,
                    onNew: _showNewAssessment,
                  ),
                  Expanded(
                    child: AnimatedSwitcher(
                      duration: const Duration(milliseconds: 220),
                      child: KeyedSubtree(
                        key: ValueKey(_page),
                        child: content,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ],
        ),
      ),
      bottomNavigationBar: desktop
          ? null
          : NavigationBar(
              selectedIndex: _page,
              onDestinationSelected: _navigate,
              backgroundColor: _panel,
              indicatorColor: _silver.withOpacity(.12),
              destinations: const [
                NavigationDestination(
                  icon: Icon(Icons.grid_view_rounded),
                  label: 'Overview',
                ),
                NavigationDestination(
                  icon: Icon(Icons.radar_rounded),
                  label: 'Assess',
                ),
                NavigationDestination(
                  icon: Icon(Icons.fact_check_outlined),
                  label: 'Findings',
                ),
                NavigationDestination(
                  icon: Icon(Icons.tune_rounded),
                  label: 'Settings',
                ),
              ],
            ),
    );
  }

  Future<void> _showNewAssessment() async {
    final target = TextEditingController();
    final reference = TextEditingController();
    bool authorized = false;
    bool submitting = false;
    String? error;
    await showDialog<void>(
      context: context,
      barrierDismissible: !submitting,
      builder: (dialogContext) => StatefulBuilder(
        builder: (context, setDialogState) => AlertDialog(
          backgroundColor: _panel,
          title: const Text('Launch assessment'),
          content: SizedBox(
            width: 460,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  const Text(
                    'Run a domain or public IP assessment through your configured NOVA API.',
                    style: TextStyle(color: _muted, height: 1.5),
                  ),
                  const SizedBox(height: 22),
                  TextField(
                    controller: target,
                    autofocus: true,
                    decoration: const InputDecoration(
                      labelText: 'Target',
                      hintText: 'example.com',
                      prefixIcon: Icon(Icons.language_rounded),
                    ),
                  ),
                  const SizedBox(height: 14),
                  TextField(
                    controller: reference,
                    decoration: const InputDecoration(
                      labelText: 'Authorization reference',
                      hintText: 'Ticket, client approval, or owner reference',
                      prefixIcon: Icon(Icons.verified_user_outlined),
                    ),
                  ),
                  const SizedBox(height: 12),
                  CheckboxListTile(
                    contentPadding: EdgeInsets.zero,
                    value: authorized,
                    onChanged: submitting
                        ? null
                        : (value) => setDialogState(
                              () => authorized = value ?? false,
                            ),
                    controlAffinity: ListTileControlAffinity.leading,
                    title: const Text(
                      'I confirm I am authorized to assess this target.',
                      style: TextStyle(fontSize: 13),
                    ),
                  ),
                  if (error != null)
                    Padding(
                      padding: const EdgeInsets.only(top: 8),
                      child: Text(error!, style: const TextStyle(color: _red)),
                    ),
                  if (submitting)
                    const Padding(
                      padding: EdgeInsets.only(top: 12),
                      child: LinearProgressIndicator(
                        color: _silver,
                        backgroundColor: _line,
                      ),
                    ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: submitting ? null : () => Navigator.pop(context),
              child: const Text('Cancel'),
            ),
            FilledButton.icon(
              onPressed: submitting
                  ? null
                  : () async {
                      if (_apiKey.isEmpty) {
                        setDialogState(() => error =
                            'Add your API key in Connection settings first.');
                        return;
                      }
                      if (target.text.trim().isEmpty ||
                          reference.text.trim().length < 3 ||
                          !authorized) {
                        setDialogState(() => error =
                            'Enter a target, a valid reference, and confirm authorization.');
                        return;
                      }
                      setDialogState(() {
                        submitting = true;
                        error = null;
                      });
                      try {
                        await _launchAssessment(
                          target.text,
                          reference.text,
                        );
                        if (dialogContext.mounted) Navigator.pop(dialogContext);
                      } catch (exception) {
                        setDialogState(() {
                          submitting = false;
                          error = exception.toString();
                        });
                      }
                    },
              icon: const Icon(Icons.play_arrow_rounded),
              label: const Text('Start assessment'),
            ),
          ],
        ),
      ),
    );
    target.dispose();
    reference.dispose();
  }
}

class _Sidebar extends StatelessWidget {
  const _Sidebar({required this.selected, required this.onSelect});
  final int selected;
  final ValueChanged<int> onSelect;

  @override
  Widget build(BuildContext context) => Container(
        width: 248,
        decoration: const BoxDecoration(
          color: _panel,
          border: Border(right: BorderSide(color: _line)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(22, 25, 18, 28),
              child: Row(
                children: [
                  Container(
                    width: 38,
                    height: 38,
                    decoration: BoxDecoration(
                      border: Border.all(color: _silver.withOpacity(.5)),
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: const Icon(Icons.bubble_chart_rounded,
                        color: _silver, size: 22),
                  ),
                  const SizedBox(width: 12),
                  const Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('NOVA', style: TextStyle(
                        fontSize: 17, fontWeight: FontWeight.w800,
                        letterSpacing: 2.4, color: _silver,
                      )),
                      Text('RECON X  /  1.1', style: TextStyle(
                        fontSize: 9, letterSpacing: 1.5, color: _muted,
                      )),
                    ],
                  ),
                ],
              ),
            ),
            const Padding(
              padding: EdgeInsets.fromLTRB(22, 0, 12, 10),
              child: Text('WORKSPACE', style: TextStyle(
                color: _muted, fontSize: 10, letterSpacing: 1.8,
                fontWeight: FontWeight.w700,
              )),
            ),
            _NavItem(icon: Icons.grid_view_rounded, label: 'Overview',
                selected: selected == 0, onTap: () => onSelect(0)),
            _NavItem(icon: Icons.radar_rounded, label: 'Assessments',
                selected: selected == 1, onTap: () => onSelect(1)),
            _NavItem(icon: Icons.fact_check_outlined, label: 'Findings',
                selected: selected == 2, onTap: () => onSelect(2)),
            const Padding(
              padding: EdgeInsets.fromLTRB(22, 26, 12, 10),
              child: Text('SYSTEM', style: TextStyle(
                color: _muted, fontSize: 10, letterSpacing: 1.8,
                fontWeight: FontWeight.w700,
              )),
            ),
            _NavItem(icon: Icons.tune_rounded, label: 'Connection',
                selected: selected == 3, onTap: () => onSelect(3)),
            const Spacer(),
            Container(
              margin: const EdgeInsets.all(14),
              padding: const EdgeInsets.all(13),
              decoration: BoxDecoration(
                color: _panelRaised,
                borderRadius: BorderRadius.circular(12),
                border: Border.all(color: _line),
              ),
              child: const Row(
                children: [
                  Icon(Icons.shield_outlined, color: _muted, size: 18),
                  SizedBox(width: 9),
                  Expanded(child: Text('AUTHORIZED USE ONLY',
                      style: TextStyle(
                        color: _muted, fontSize: 9, letterSpacing: 1.1,
                      ))),
                ],
              ),
            ),
          ],
        ),
      );
}

class _NavItem extends StatelessWidget {
  const _NavItem({required this.icon, required this.label,
    required this.selected, required this.onTap});
  final IconData icon;
  final String label;
  final bool selected;
  final VoidCallback onTap;

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 3),
        child: Material(
          color: selected ? _silver.withOpacity(.09) : Colors.transparent,
          borderRadius: BorderRadius.circular(9),
          child: InkWell(
            onTap: onTap,
            borderRadius: BorderRadius.circular(9),
            child: Container(
              height: 44,
              padding: const EdgeInsets.symmetric(horizontal: 12),
              decoration: selected
                  ? const BoxDecoration(
                      border: Border(
                        left: BorderSide(color: _silver, width: 2),
                      ),
                    )
                  : null,
              child: Row(
                children: [
                  Icon(icon, size: 18,
                      color: selected ? _silver : _muted),
                  const SizedBox(width: 12),
                  Text(label, style: TextStyle(
                    color: selected ? _silver : _muted,
                    fontSize: 13,
                    fontWeight: selected ? FontWeight.w600 : FontWeight.w400,
                  )),
                ],
              ),
            ),
          ),
        ),
      );
}

class _TopBar extends StatelessWidget {
  const _TopBar({required this.title, required this.apiOnline,
    required this.onNew});
  final String title;
  final bool apiOnline;
  final VoidCallback onNew;

  @override
  Widget build(BuildContext context) {
    final compact = MediaQuery.sizeOf(context).width < 560;
    return Container(
      height: 68,
      padding: EdgeInsets.symmetric(horizontal: compact ? 14 : 26),
      decoration: const BoxDecoration(
        color: _bg,
        border: Border(bottom: BorderSide(color: _line)),
      ),
      child: Row(
        children: [
          Text(title, style: const TextStyle(
            fontSize: 15, fontWeight: FontWeight.w600, color: _silver,
          )),
          const Spacer(),
          if (!compact) ...[
            Container(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 7),
              decoration: BoxDecoration(
                color: _panel,
                borderRadius: BorderRadius.circular(20),
                border: Border.all(color: _line),
              ),
              child: Row(
                children: [
                  Container(
                    width: 7, height: 7,
                    decoration: BoxDecoration(
                      color: apiOnline ? _green : _amber,
                      shape: BoxShape.circle,
                    ),
                  ),
                  const SizedBox(width: 7),
                  Text(apiOnline ? 'API CONNECTED' : 'API UNVERIFIED',
                    style: const TextStyle(
                      color: _muted, fontSize: 9, letterSpacing: 1,
                    )),
                ],
              ),
            ),
            const SizedBox(width: 14),
          ],
          FilledButton.icon(
            onPressed: onNew,
            style: FilledButton.styleFrom(
              backgroundColor: _silver,
              foregroundColor: _bg,
              padding: EdgeInsets.symmetric(
                horizontal: compact ? 10 : 14, vertical: 12),
            ),
            icon: const Icon(Icons.add, size: 17),
            label: Text(compact ? 'New' : 'New assessment'),
          ),
        ],
      ),
    );
  }
}

class _OverviewPage extends StatelessWidget {
  const _OverviewPage({
    required this.apiStatus, required this.apiError,
    required this.healthBusy, required this.assessments,
    required this.onRefresh, required this.onNew,
    required this.onOpen, required this.onNavigate,
  });
  final String? apiStatus;
  final String? apiError;
  final bool healthBusy;
  final List<Map<String, dynamic>> assessments;
  final VoidCallback onRefresh;
  final VoidCallback onNew;
  final ValueChanged<String> onOpen;
  final ValueChanged<int> onNavigate;

  @override
  Widget build(BuildContext context) {
    final findings = assessments.fold<int>(
      0, (sum, item) => sum + _int(item['finding_count']),
    );
    final critical = assessments.fold<int>(0, (sum, item) {
      final list = item['findings'];
      if (list is! List) return sum;
      return sum + list.where((f) =>
        f is Map && (f['severity']?.toString().toLowerCase() == 'critical')
      ).length;
    });
    return _PageScroll(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const _Eyebrow('SECURITY INTELLIGENCE PLATFORM'),
          const SizedBox(height: 9),
          const Text('Reconnaissance,\nwith clarity.',
            style: TextStyle(
              color: _silver, fontSize: 35, height: 1.08,
              fontWeight: FontWeight.w700, letterSpacing: -.8,
            )),
          const SizedBox(height: 12),
          const Text(
            'A focused command surface for authorized domain intelligence and security assessment.',
            style: TextStyle(color: _muted, fontSize: 13, height: 1.55),
          ),
          const SizedBox(height: 25),
          LayoutBuilder(builder: (context, constraints) {
            final count = constraints.maxWidth > 1050 ? 4 :
                constraints.maxWidth > 620 ? 2 : 1;
            final cards = [
              _MetricCard(label: 'API SERVICE', value: healthBusy
                  ? 'CHECKING' : apiStatus == null ? 'OFFLINE' : 'ONLINE',
                detail: apiError ?? 'Health endpoint status',
                icon: Icons.hub_outlined,
                accent: apiStatus == null ? _amber : _green),
              _MetricCard(label: 'SESSION ASSESSMENTS',
                value: assessments.length.toString(),
                detail: 'Loaded in this session',
                icon: Icons.radar_rounded),
              _MetricCard(label: 'FINDINGS COLLECTED',
                value: findings.toString(),
                detail: 'Across loaded assessments',
                icon: Icons.manage_search_rounded),
              _MetricCard(label: 'CRITICAL FINDINGS',
                value: critical.toString(),
                detail: 'Requires careful review',
                icon: Icons.priority_high_rounded,
                accent: critical > 0 ? _red : _silver),
            ];
            return GridView.count(
              crossAxisCount: count,
              shrinkWrap: true,
              physics: const NeverScrollableScrollPhysics(),
              crossAxisSpacing: 12,
              mainAxisSpacing: 12,
              childAspectRatio: count == 1 ? 3.1 : 2.0,
              children: cards,
            );
          }),
          const SizedBox(height: 24),
          _Panel(
            child: Row(
              children: [
                Container(
                  width: 46, height: 46,
                  decoration: BoxDecoration(
                    color: _silver.withOpacity(.08),
                    borderRadius: BorderRadius.circular(12),
                  ),
                  child: const Icon(Icons.radar_rounded, color: _silver),
                ),
                const SizedBox(width: 15),
                const Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text('Start a new assessment',
                        style: TextStyle(color: _silver,
                          fontWeight: FontWeight.w600, fontSize: 14)),
                      SizedBox(height: 4),
                      Text('Collect DNS, registration, TLS, web-header and asset evidence.',
                        style: TextStyle(color: _muted, fontSize: 11)),
                    ],
                  ),
                ),
                OutlinedButton(
                  onPressed: onNew,
                  style: OutlinedButton.styleFrom(
                    foregroundColor: _silver,
                    side: const BorderSide(color: _line),
                  ),
                  child: const Text('Launch'),
                ),
              ],
            ),
          ),
          const SizedBox(height: 24),
          Row(
            children: [
              const Expanded(child: _SectionTitle(
                title: 'Recent assessments',
                subtitle: 'Results loaded during this session',
              )),
              TextButton(
                onPressed: () => onNavigate(1),
                child: const Text('View all'),
              ),
              IconButton(
                tooltip: 'Check API health',
                onPressed: onRefresh,
                icon: const Icon(Icons.refresh_rounded, color: _muted),
              ),
            ],
          ),
          const SizedBox(height: 10),
          if (assessments.isEmpty)
            const _EmptyState(
              icon: Icons.radar_rounded,
              title: 'No assessments loaded',
              message: 'Launch an authorized assessment to see its results here.',
            )
          else
            ...assessments.take(5).map((item) => _AssessmentTile(
              item: item,
              onTap: () {
                final id = item['assessment_id']?.toString() ?? '';
                if (id.isNotEmpty) onOpen(id);
              },
            )),
        ],
      ),
    );
  }
}

class _AssessmentsPage extends StatelessWidget {
  const _AssessmentsPage({required this.assessments,
    required this.selected, required this.onNew, required this.onOpen});
  final List<Map<String, dynamic>> assessments;
  final Map<String, dynamic>? selected;
  final VoidCallback onNew;
  final ValueChanged<String> onOpen;

  @override
  Widget build(BuildContext context) => _PageScroll(
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const _Eyebrow('OPERATIONS / ASSESSMENT HISTORY'),
        const SizedBox(height: 8),
        const Text('Assessments', style: TextStyle(
          color: _silver, fontSize: 30, fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        const Text('Assessment history is session-based. The current API does not expose a list endpoint.',
          style: TextStyle(color: _muted, fontSize: 12)),
        const SizedBox(height: 22),
        if (assessments.isEmpty)
          _EmptyState(
            icon: Icons.radar_rounded,
            title: 'Nothing here yet',
            message: 'Create an assessment or retrieve one by its assessment ID.',
            action: OutlinedButton.icon(
              onPressed: onNew,
              icon: const Icon(Icons.add),
              label: const Text('New assessment'),
            ),
          )
        else
          ...assessments.map((item) => _AssessmentTile(
            item: item,
            onTap: () {
              final id = item['assessment_id']?.toString() ?? '';
              if (id.isNotEmpty) onOpen(id);
            },
          )),
        const SizedBox(height: 20),
        _RetrieveAssessment(onRetrieve: onOpen),
        if (selected != null) ...[
          const SizedBox(height: 24),
          _SectionTitle(title: 'Selected assessment',
            subtitle: selected!['assessment_id']?.toString() ?? ''),
          const SizedBox(height: 10),
          _AssessmentDetail(item: selected!),
        ],
      ],
    ),
  );
}

class _RetrieveAssessment extends StatefulWidget {
  const _RetrieveAssessment({required this.onRetrieve});
  final ValueChanged<String> onRetrieve;
  @override
  State<_RetrieveAssessment> createState() => _RetrieveAssessmentState();
}
class _RetrieveAssessmentState extends State<_RetrieveAssessment> {
  final controller = TextEditingController();
  @override
  void dispose() { controller.dispose(); super.dispose(); }
  @override
  Widget build(BuildContext context) => _Panel(
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const Text('Retrieve by ID', style: TextStyle(
        color: _silver, fontWeight: FontWeight.w600)),
      const SizedBox(height: 5),
      const Text('Load a previously saved assessment from the API database.',
        style: TextStyle(color: _muted, fontSize: 11)),
      const SizedBox(height: 12),
      Row(children: [
        Expanded(child: TextField(
          controller: controller,
          decoration: const InputDecoration(
            hintText: 'Paste assessment ID',
            prefixIcon: Icon(Icons.tag),
          ),
        )),
        const SizedBox(width: 10),
        FilledButton(
          onPressed: () {
            if (controller.text.trim().isNotEmpty) {
              widget.onRetrieve(controller.text.trim());
            }
          },
          child: const Text('Retrieve'),
        ),
      ]),
    ]),
  );
}

class _AssessmentDetail extends StatelessWidget {
  const _AssessmentDetail({required this.item});
  final Map<String, dynamic> item;
  @override
  Widget build(BuildContext context) {
    final findings = item['findings'] is List
        ? (item['findings'] as List).whereType<Map>().toList()
        : <Map>[];
    return _Panel(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Wrap(spacing: 8, runSpacing: 8, children: [
          _StatusPill(value: item['status']?.toString() ?? 'unknown'),
          _StatusPill(value: '${_int(item['finding_count'])} findings'),
        ]),
        const SizedBox(height: 12),
        Text(item['target']?.toString() ?? 'Unknown target',
          style: const TextStyle(color: _silver, fontSize: 17)),
        const SizedBox(height: 6),
        Text('ID  ${item['assessment_id'] ?? '—'}',
          style: const TextStyle(color: _muted, fontSize: 10)),
        const SizedBox(height: 15),
        if (item['risk'] is Map)
          Text('Risk indicator  ${(item['risk'] as Map)['score'] ?? '—'} / 10 · ${(item['risk'] as Map)['level'] ?? 'unknown'}',
            style: const TextStyle(color: _silver, fontSize: 12)),
        const SizedBox(height: 15),
        const Divider(color: _line),
        if (findings.isEmpty)
          const Text('No findings were returned.',
            style: TextStyle(color: _muted, fontSize: 12))
        else
          ...findings.take(12).map((f) => _FindingTile(finding: f)),
      ]),
    );
  }
}

class _FindingsPage extends StatefulWidget {
  const _FindingsPage({required this.assessments});
  final List<Map<String, dynamic>> assessments;
  @override
  State<_FindingsPage> createState() => _FindingsPageState();
}
class _FindingsPageState extends State<_FindingsPage> {
  String _filter = 'all';
  String _query = '';

  @override
  Widget build(BuildContext context) {
    final all = <Map>[];
    for (final assessment in widget.assessments) {
      final list = assessment['findings'];
      if (list is List) {
        for (final finding in list) {
          if (finding is Map) all.add(finding);
        }
      }
    }
    final filtered = all.where((f) {
      final severity = f['severity']?.toString().toLowerCase() ?? 'info';
      final text = '${f['title']} ${f['category']} ${f['target']}'.toLowerCase();
      return (_filter == 'all' || severity == _filter) &&
          text.contains(_query.toLowerCase());
    }).toList();
    return _PageScroll(
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        const _Eyebrow('EVIDENCE / TRIAGE'),
        const SizedBox(height: 8),
        const Text('Findings', style: TextStyle(
          color: _silver, fontSize: 30, fontWeight: FontWeight.w700)),
        const SizedBox(height: 8),
        const Text('Evidence returned by assessments loaded in this session.',
          style: TextStyle(color: _muted, fontSize: 12)),
        const SizedBox(height: 20),
        TextField(
          onChanged: (value) => setState(() => _query = value),
          decoration: const InputDecoration(
            hintText: 'Search title, category, or target',
            prefixIcon: Icon(Icons.search_rounded),
          ),
        ),
        const SizedBox(height: 12),
        Wrap(spacing: 7, children: ['all','critical','high','medium','low','info']
          .map((value) => ChoiceChip(
            label: Text(value.toUpperCase(),
              style: const TextStyle(fontSize: 9, letterSpacing: .6)),
            selected: _filter == value,
            onSelected: (_) => setState(() => _filter = value),
            selectedColor: _silver.withOpacity(.16),
            backgroundColor: _panel,
            side: const BorderSide(color: _line),
          )).toList()),
        const SizedBox(height: 16),
        if (filtered.isEmpty)
          _EmptyState(
            icon: Icons.fact_check_outlined,
            title: all.isEmpty ? 'No evidence loaded' : 'No matching findings',
            message: all.isEmpty
              ? 'Complete or retrieve an assessment to populate the evidence view.'
              : 'Try another severity filter or search term.',
          )
        else ...[
          Text('${filtered.length} RECORDS',
            style: const TextStyle(color: _muted, fontSize: 10,
              letterSpacing: 1.4)),
          const SizedBox(height: 8),
          ...filtered.map((f) => _FindingTile(finding: f)),
        ],
      ]),
    );
  }
}

class _ConnectionPage extends StatefulWidget {
  const _ConnectionPage({
    required this.baseUrl, required this.apiKeyConfigured,
    required this.apiStatus, required this.apiError,
    required this.busy, required this.onSave, required this.onCheck,
  });
  final String baseUrl;
  final bool apiKeyConfigured;
  final String? apiStatus;
  final String? apiError;
  final bool busy;
  final Future<void> Function(String, String) onSave;
  final VoidCallback onCheck;

  @override
  State<_ConnectionPage> createState() => _ConnectionPageState();
}
class _ConnectionPageState extends State<_ConnectionPage> {
  late final TextEditingController _url;
  final _key = TextEditingController();
  bool _showKey = false;
  @override
  void initState() {
    super.initState();
    _url = TextEditingController(text: widget.baseUrl);
  }
  @override
  void dispose() {
    _url.dispose(); _key.dispose(); super.dispose();
  }
  @override
  Widget build(BuildContext context) => _PageScroll(
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      const _Eyebrow('SYSTEM / API CONFIGURATION'),
      const SizedBox(height: 8),
      const Text('Connection', style: TextStyle(
        color: _silver, fontSize: 30, fontWeight: FontWeight.w700)),
      const SizedBox(height: 8),
      const Text('Connect this interface to your local NOVA Recon X FastAPI service.',
        style: TextStyle(color: _muted, fontSize: 12)),
      const SizedBox(height: 22),
      _Panel(child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text('API endpoint', style: TextStyle(
            color: _silver, fontSize: 14, fontWeight: FontWeight.w600)),
          const SizedBox(height: 6),
          const Text('Desktop default: http://127.0.0.1:8000. For Android, use the PC LAN address when the API runs on your computer.',
            style: TextStyle(color: _muted, fontSize: 11, height: 1.5)),
          const SizedBox(height: 16),
          TextField(
            controller: _url,
            keyboardType: TextInputType.url,
            decoration: const InputDecoration(
              labelText: 'Base URL',
              prefixIcon: Icon(Icons.link_rounded),
            ),
          ),
          const SizedBox(height: 14),
          TextField(
            controller: _key,
            obscureText: !_showKey,
            decoration: InputDecoration(
              labelText: 'NOVA API key',
              hintText: widget.apiKeyConfigured
                  ? 'Key is active for this session — enter to replace'
                  : 'Enter X-NOVA-API-Key value',
              prefixIcon: const Icon(Icons.key_rounded),
              suffixIcon: IconButton(
                onPressed: () => setState(() => _showKey = !_showKey),
                icon: Icon(_showKey
                    ? Icons.visibility_off_outlined
                    : Icons.visibility_outlined),
              ),
            ),
          ),
          const SizedBox(height: 8),
          const Text('The API key is kept in memory only and is not written to device storage. Re-enter it after restarting the app.',
            style: TextStyle(color: _muted, fontSize: 10, height: 1.5)),
          const SizedBox(height: 18),
          Wrap(spacing: 10, runSpacing: 8, children: [
            FilledButton.icon(
              onPressed: widget.busy ? null : () async {
                await widget.onSave(_url.text, _key.text);
                _key.clear();
              },
              icon: const Icon(Icons.save_outlined),
              label: const Text('Save & connect'),
              style: FilledButton.styleFrom(
                backgroundColor: _silver, foregroundColor: _bg),
            ),
            OutlinedButton.icon(
              onPressed: widget.onCheck,
              icon: const Icon(Icons.sync_rounded),
              label: const Text('Test health endpoint'),
            ),
          ]),
        ],
      )),
      const SizedBox(height: 16),
      _Panel(child: Row(children: [
        Icon(widget.apiStatus == null
          ? Icons.cloud_off_outlined : Icons.cloud_done_outlined,
          color: widget.apiStatus == null ? _amber : _green, size: 23),
        const SizedBox(width: 12),
        Expanded(child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(widget.apiStatus == null ? 'Not connected' : 'API reachable',
              style: const TextStyle(color: _silver,
                fontWeight: FontWeight.w600)),
            const SizedBox(height: 3),
            Text(widget.apiError ?? 'Health endpoint responded: ${widget.apiStatus ?? 'not checked'}',
              style: const TextStyle(color: _muted, fontSize: 11)),
          ],
        )),
        if (widget.busy)
          const SizedBox(width: 18, height: 18,
            child: CircularProgressIndicator(strokeWidth: 2)),
      ])),
      const SizedBox(height: 18),
      const _SectionTitle(title: 'API contract',
        subtitle: 'Endpoints currently implemented by the Python backend'),
      const SizedBox(height: 10),
      const _EndpointRow(method: 'GET', path: '/api/health',
        note: 'Public service health'),
      const _EndpointRow(method: 'POST', path: '/api/assessments',
        note: 'Run an authorized assessment · API key required'),
      const _EndpointRow(method: 'GET', path: '/api/assessments/{id}',
        note: 'Retrieve assessment evidence · API key required'),
    ]),
  );
}

class _EndpointRow extends StatelessWidget {
  const _EndpointRow({required this.method, required this.path,
    required this.note});
  final String method, path, note;
  @override
  Widget build(BuildContext context) => Container(
    margin: const EdgeInsets.only(bottom: 8),
    padding: const EdgeInsets.all(13),
    decoration: BoxDecoration(
      color: _panel, borderRadius: BorderRadius.circular(10),
      border: Border.all(color: _line),
    ),
    child: Row(children: [
      Container(width: 46, padding: const EdgeInsets.symmetric(vertical: 5),
        decoration: BoxDecoration(
          color: _silver.withOpacity(.08),
          borderRadius: BorderRadius.circular(5)),
        child: Text(method, textAlign: TextAlign.center,
          style: const TextStyle(color: _silver, fontSize: 9,
            fontWeight: FontWeight.w800))),
      const SizedBox(width: 12),
      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(path, style: const TextStyle(color: _silver,
            fontSize: 12, fontFamily: 'monospace')),
          const SizedBox(height: 3),
          Text(note, style: const TextStyle(color: _muted, fontSize: 10)),
        ])),
    ]),
  );
}

class _AssessmentTile extends StatelessWidget {
  const _AssessmentTile({required this.item, required this.onTap});
  final Map<String, dynamic> item;
  final VoidCallback onTap;
  @override
  Widget build(BuildContext context) => Container(
    margin: const EdgeInsets.only(bottom: 8),
    decoration: BoxDecoration(
      color: _panel, borderRadius: BorderRadius.circular(11),
      border: Border.all(color: _line),
    ),
    child: ListTile(
      onTap: onTap,
      contentPadding: const EdgeInsets.symmetric(horizontal: 15, vertical: 4),
      leading: Container(
        width: 36, height: 36,
        decoration: BoxDecoration(
          color: _silver.withOpacity(.07),
          borderRadius: BorderRadius.circular(9)),
        child: const Icon(Icons.language_rounded, color: _silver, size: 18),
      ),
      title: Text(item['target']?.toString() ?? 'Unknown target',
        style: const TextStyle(color: _silver, fontSize: 13,
          fontWeight: FontWeight.w600)),
      subtitle: Text(
        '${item['assessment_id'] ?? 'No ID'}  ·  ${_int(item['finding_count'])} findings',
        style: const TextStyle(color: _muted, fontSize: 10)),
      trailing: Row(mainAxisSize: MainAxisSize.min, children: [
        _StatusPill(value: item['status']?.toString() ?? 'unknown'),
        const SizedBox(width: 7),
        const Icon(Icons.chevron_right_rounded, color: _muted),
      ]),
    ),
  );
}

class _FindingTile extends StatelessWidget {
  const _FindingTile({required this.finding});
  final Map finding;
  @override
  Widget build(BuildContext context) {
    final severity = finding['severity']?.toString().toLowerCase() ?? 'info';
    final color = _severityColor(severity);
    return Container(
      margin: const EdgeInsets.only(bottom: 8),
      padding: const EdgeInsets.all(13),
      decoration: BoxDecoration(
        color: _panel, borderRadius: BorderRadius.circular(10),
        border: Border.all(color: _line),
      ),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Container(width: 3, height: 40,
          decoration: BoxDecoration(color: color,
            borderRadius: BorderRadius.circular(4))),
        const SizedBox(width: 12),
        Expanded(child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(finding['title']?.toString() ?? 'Untitled evidence',
              style: const TextStyle(color: _silver, fontSize: 12,
                fontWeight: FontWeight.w600)),
            const SizedBox(height: 4),
            Text(finding['description']?.toString() ?? '',
              maxLines: 2, overflow: TextOverflow.ellipsis,
              style: const TextStyle(color: _muted, fontSize: 10, height: 1.4)),
            const SizedBox(height: 6),
            Text('${finding['category'] ?? 'uncategorized'}  ·  ${finding['target'] ?? ''}',
              style: const TextStyle(color: _muted, fontSize: 9)),
          ],
        )),
        const SizedBox(width: 8),
        _SeverityPill(value: severity),
      ]),
    );
  }
}

class _MetricCard extends StatelessWidget {
  const _MetricCard({required this.label, required this.value,
    required this.detail, required this.icon, this.accent = _silver});
  final String label, value, detail;
  final IconData icon;
  final Color accent;
  @override
  Widget build(BuildContext context) => _Panel(
    padding: const EdgeInsets.all(15),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start,
      mainAxisAlignment: MainAxisAlignment.spaceBetween, children: [
        Row(children: [
          Expanded(child: Text(label, style: const TextStyle(
            color: _muted, fontSize: 9, letterSpacing: 1.2,
            fontWeight: FontWeight.w700))),
          Icon(icon, color: _muted, size: 17),
        ]),
        Text(value, style: TextStyle(
          color: accent, fontSize: 25, fontWeight: FontWeight.w700,
          letterSpacing: -.5)),
        Text(detail, maxLines: 1, overflow: TextOverflow.ellipsis,
          style: const TextStyle(color: _muted, fontSize: 10)),
      ]),
  );
}

class _Panel extends StatelessWidget {
  const _Panel({required this.child, this.padding =
    const EdgeInsets.all(16)});
  final Widget child;
  final EdgeInsets padding;
  @override
  Widget build(BuildContext context) => Container(
    width: double.infinity,
    padding: padding,
    decoration: BoxDecoration(
      color: _panel,
      borderRadius: BorderRadius.circular(12),
      border: Border.all(color: _line),
    ),
    child: child,
  );
}

class _PageScroll extends StatelessWidget {
  const _PageScroll({required this.child});
  final Widget child;
  @override
  Widget build(BuildContext context) => Scrollbar(
    child: SingleChildScrollView(
      padding: const EdgeInsets.fromLTRB(28, 25, 28, 34),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 1240),
          child: child,
        ),
      ),
    ),
  );
}

class _SectionTitle extends StatelessWidget {
  const _SectionTitle({required this.title, required this.subtitle});
  final String title, subtitle;
  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Text(title, style: const TextStyle(color: _silver,
        fontSize: 15, fontWeight: FontWeight.w600)),
      const SizedBox(height: 4),
      Text(subtitle, style: const TextStyle(color: _muted, fontSize: 10)),
    ],
  );
}

class _Eyebrow extends StatelessWidget {
  const _Eyebrow(this.text);
  final String text;
  @override
  Widget build(BuildContext context) => Text(text,
    style: const TextStyle(color: _muted, fontSize: 9,
      letterSpacing: 1.8, fontWeight: FontWeight.w700));
}

class _EmptyState extends StatelessWidget {
  const _EmptyState({required this.icon, required this.title,
    required this.message, this.action});
  final IconData icon;
  final String title, message;
  final Widget? action;
  @override
  Widget build(BuildContext context) => Container(
    width: double.infinity,
    padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 30),
    decoration: BoxDecoration(
      color: _panel, borderRadius: BorderRadius.circular(12),
      border: Border.all(color: _line),
    ),
    child: Column(children: [
      Icon(icon, color: _muted, size: 28),
      const SizedBox(height: 12),
      Text(title, style: const TextStyle(color: _silver,
        fontSize: 14, fontWeight: FontWeight.w600)),
      const SizedBox(height: 5),
      Text(message, textAlign: TextAlign.center,
        style: const TextStyle(color: _muted, fontSize: 11, height: 1.5)),
      if (action != null) ...[const SizedBox(height: 14), action!],
    ]),
  );
}

class _StatusPill extends StatelessWidget {
  const _StatusPill({required this.value});
  final String value;
  @override
  Widget build(BuildContext context) {
    final normalized = value.toLowerCase();
    final color = normalized == 'completed' || normalized == 'online'
      ? _green
      : normalized == 'failed' || normalized == 'critical'
        ? _red : _amber;
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 5),
      decoration: BoxDecoration(
        color: color.withOpacity(.09),
        borderRadius: BorderRadius.circular(5),
        border: Border.all(color: color.withOpacity(.25)),
      ),
      child: Text(value.toUpperCase(),
        style: TextStyle(color: color, fontSize: 8,
          fontWeight: FontWeight.w700, letterSpacing: .5)),
    );
  }
}

class _SeverityPill extends StatelessWidget {
  const _SeverityPill({required this.value});
  final String value;
  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 5),
    decoration: BoxDecoration(
      color: _severityColor(value).withOpacity(.1),
      borderRadius: BorderRadius.circular(5),
    ),
    child: Text(value.toUpperCase(), style: TextStyle(
      color: _severityColor(value), fontSize: 8,
      fontWeight: FontWeight.w700, letterSpacing: .5)),
  );
}

Color _severityColor(String value) => switch (value.toLowerCase()) {
  'critical' => _red,
  'high' => const Color(0xFFE59A79),
  'medium' => _amber,
  'low' => const Color(0xFF9CB7C7),
  _ => _muted,
};

int _int(dynamic value) => value is num ? value.toInt() : int.tryParse('$value') ?? 0;
