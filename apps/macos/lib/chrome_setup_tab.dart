import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';

import 'agent_bridge.dart';
import 'app_ui.dart';

enum _BrowserSection { extensions, sync }

class BrowserConnectionPage extends StatefulWidget {
  const BrowserConnectionPage({
    super.key,
    required this.active,
    required this.busy,
    this.openExtensions = false,
  });

  final bool active, busy;
  final bool openExtensions;

  @override
  State<BrowserConnectionPage> createState() => _BrowserConnectionPageState();
}

class _BrowserConnectionPageState extends State<BrowserConnectionPage> {
  _BrowserSection _section = _BrowserSection.extensions;

  @override
  void didUpdateWidget(covariant BrowserConnectionPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.openExtensions && !oldWidget.openExtensions) {
      _section = _BrowserSection.extensions;
    }
  }

  @override
  Widget build(BuildContext context) {
    final showExtensions = _section == _BrowserSection.extensions;
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(24, 6, 24, 12),
        child: Align(alignment: Alignment.centerLeft, child: SegmentedButton<_BrowserSection>(
          showSelectedIcon: false,
          segments: const [
            ButtonSegment(value: _BrowserSection.extensions, icon: Icon(Icons.extension_outlined),
              label: LText('navigation.browserExtensions.title')),
            ButtonSegment(value: _BrowserSection.sync, icon: Icon(Icons.sync_rounded),
              label: LText('navigation.browser.sync')),
          ],
          selected: {_section},
          onSelectionChanged: (selection) => setState(() => _section = selection.single),
        )),
      ),
      Expanded(child: IndexedStack(index: _section.index, children: [
        ExcludeFocus(excluding: !showExtensions, child: _BrowserExtensionsPage(
          active: widget.active && showExtensions, busy: widget.busy,
        )),
        ExcludeFocus(excluding: showExtensions, child: _BrowserSyncSettingsPage(
          active: widget.active && !showExtensions,
        )),
      ])),
    ]);
  }
}

class _BrowserExtensionsPage extends StatefulWidget {
  const _BrowserExtensionsPage({required this.active, required this.busy});

  final bool busy;
  final bool active;

  @override
  State<_BrowserExtensionsPage> createState() => _BrowserExtensionsPageState();
}

class _BrowserExtensionsPageState extends State<_BrowserExtensionsPage> {
  final _extensionId = TextEditingController();
  Map<String, dynamic> _host = {};
  String _message = '';
  bool _working = false, _refreshing = false;
  bool _firefoxAction = false;
  final _browserPaused = <String, bool>{};
  final _pauseErrors = <String, String>{};

  @override
  void dispose() {
    _extensionId.dispose();
    super.dispose();
  }

  @override
  void initState() {
    super.initState();
    if (widget.active) _refresh();
  }

  @override
  void didUpdateWidget(covariant _BrowserExtensionsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !oldWidget.active && !_working) _refresh();
  }

  Future<void> _refresh({bool reloadId = false}) async {
    if (!mounted || _refreshing) return;
    setState(() => _refreshing = true);
    try {
      final host = await AgentBridge.chromeHostStatus();
      if (mounted) setState(() {
        final hasDraft = _extensionId.text != (_host['stored_extension_id']?.toString() ?? '');
        _host = host;
        if (host['extension_id_read_error'] != true && (!hasDraft || reloadId)) {
          _extensionId.text = host['stored_extension_id']?.toString() ?? '';
        }
      });
      if (!kDebugMode) {
        await Future.wait([_loadBrowserPause('chrome'), _loadBrowserPause('firefox')]);
      }
    } catch (e) {
      if (mounted) setState(() => _message = tr('browser.errors.readConfiguration',
        args: {'error': e is AgentException ? AgentBridge.diagnosticMessage(e) : tr('diagnostics.labels.text')}));
    } finally {
      if (mounted) setState(() => _refreshing = false);
    }
  }

  Future<void> _run(String label, Future<void> Function() action, {bool firefox = false}) async {
    if (widget.busy || _working || _refreshing || !mounted) return;
    setState(() {
      _working = true;
      _message = '';
      _firefoxAction = firefox;
    });
    try {
      await action();
    } catch (e) {
      if (mounted)
        setState(() => _message =
            tr('browser.status.operationFailed', args: {'label': label, 'error': e is AgentException ? AgentBridge.diagnosticMessage(e) : tr('diagnostics.labels.text')}));
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  Future<void> _installHost() async {
    final id = _extensionId.text.trim();
    await _run(tr('browser.connection.save'), () async {
      final r = await AgentBridge.installChromeHost(id);
      if (!mounted) return;
      final firefoxNote = r['firefox_ok'] == false ? (r['firefox_message']?.toString() ?? '') : '';
      setState(() {
        _message = [r['message']?.toString() ?? r.toString(), firefoxNote]
            .where((line) => line.isNotEmpty)
            .join('\n');
      });
      await _refresh(reloadId: r['ok'] == true);
    });
  }

  Future<void> _loadBrowserPause(String browser) async {
    try {
      final state = AgentBridge.payloadOf(await AgentBridge.request({'type': 'browser_integration', 'browser': browser}));
      final paused = state['paused'] as bool;
      if (mounted) setState(() {
        _browserPaused[browser] = paused;
        _pauseErrors.remove(browser);
      });
    } catch (_) {
      if (mounted) setState(() {
        _browserPaused.remove(browser);
        _pauseErrors[browser] = 'browser.connection.pauseReadFailed';
      });
    }
  }

  Future<void> _setBrowserPaused(String browser, bool paused) async {
    if (widget.busy || _working || _refreshing) return;
    setState(() { _working = true; _pauseErrors.remove(browser); });
    try {
      final state = AgentBridge.payloadOf(await AgentBridge.request({
        'type': 'browser_integration', 'browser': browser, 'paused': paused,
      }));
      final saved = state['paused'] as bool;
      if (mounted) setState(() => _browserPaused[browser] = saved);
    } catch (_) {
      if (mounted) setState(() => _pauseErrors[browser] = 'browser.connection.pauseWriteFailed');
    } finally {
      if (mounted) setState(() => _working = false);
    }
  }

  Widget _browserSwitch(String browser, String name, bool busy) {
    final paused = _browserPaused[browser];
    final error = _pauseErrors[browser];
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      SwitchListTile(
        contentPadding: EdgeInsets.zero,
        title: LText('browser.connection.allowForBrowser', args: {'browser': name}),
        subtitle: paused == true ? const LText('browser.connection.browserPaused') : null,
        value: paused == false,
        onChanged: busy || paused == null ? null : (enabled) => _setBrowserPaused(browser, !enabled),
      ),
      if (error != null) AppNotice(error),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    final manifestOk = _host['manifest_exists'] == true;
    final hostBinOk = _host['installed_host_exists'] == true;
    final extDirOk = _host['extension_dir_exists'] == true;
    final idMatch = _host['host_id_matches_manifest'] == true;
    final trustedHostOk = _host['trusted_host_configured'] == true;
    final hostCurrent = _host['installed_host_current'] == true;
    final hostPathMatch = _host['manifest_host_matches_installed'] == true;
    final stored = _host['stored_extension_id']?.toString() ?? '';
    final manifestId = _host['manifest_extension_id']?.toString() ?? '';
    final firefoxManifestOk = _host['firefox_manifest_exists'] == true;
    final firefoxId = _host['firefox_extension_id']?.toString() ?? '';
    final firefoxManifestId = _host['firefox_manifest_extension_id']?.toString() ?? '';
    final firefoxReady = firefoxManifestOk &&
        _host['firefox_id_matches'] == true &&
        _host['firefox_host_matches_installed'] == true &&
        hostBinOk &&
        trustedHostOk &&
        hostCurrent;
    final configured = manifestOk &&
        hostBinOk &&
        idMatch &&
        trustedHostOk &&
        hostCurrent &&
        hostPathMatch;
    final busy = widget.busy || _working || _refreshing;

    return AbsorbPointer(
      absorbing: busy,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(24, 6, 24, 24),
        children: [
          AppPanel(
            title: tr('browser.build.title'),
            subtitle: tr('browser.build.description'),
            icon: Icons.language_rounded,
            trailing: AppStatusBadge(configured ? tr('browser.build.text') : tr('browser.build.text.item2'),
                color: configured ? AppColors.green : AppColors.muted),
            child: Column(children: [
              if ((_host['signing_error'] ?? '') != '') AppNotice(_host['signing_error'] as String),
              _StepTile(
                step: 1,
                title: tr('browser.build.title.item2'),
                detail: extDirOk
                    ? tr('browser.build.text.item3')
                    : tr('browser.build.text.item4'),
                ok: extDirOk,
              ),
              _StepTile(
                step: 2,
                title: tr('browser.build.title.item3'),
                detail: manifestId.isNotEmpty && !idMatch
                    ? tr('browser.build.text.item5')
                    : tr('browser.build.text.item6'),
                ok: stored.isNotEmpty,
              ),
              _StepTile(
                step: 3,
                title: tr('browser.build.title.item4'),
                detail: configured
                    ? tr('browser.build.text.item7')
                    : tr('browser.build.text.item8'),
                ok: configured,
              ),
            ]),
          ),
          const SizedBox(height: 16),
          AppPanel(
            title: tr('browser.build.title.item5'),
            icon: Icons.extension_outlined,
            child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  if (!kDebugMode) _browserSwitch('chrome', 'Chrome', busy),
                  AppFieldRow(label: tr('browser.build.text.item9'), help: tr('browser.connection.idHelp'), child: TextField(
                    controller: _extensionId,
                    enabled: !busy,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: InputDecoration(hintText: tr('browser.build.text.item10')),
                    onSubmitted: (_) => _installHost(),
                  )),
                  const SizedBox(height: 14),
                  Wrap(spacing: 10, runSpacing: 10, children: [
                    FilledButton.icon(
                        onPressed: busy ? null : _installHost,
                        icon: const Icon(Icons.link_rounded),
                        label: const LText('browser.connection.save')),
                    OutlinedButton.icon(
                      onPressed: () => _run(tr('browser.build.text.item12'), () async {
                        final r = await AgentBridge.revealChromeExtensionDir();
                        if (mounted)
                          setState(
                              () => _message = r['message']?.toString() ?? '');
                      }),
                      icon: const Icon(Icons.folder_open_rounded),
                      label: const LText('browser.build.text.item13'),
                    ),
                    OutlinedButton.icon(
                      onPressed: () => _run(tr('browser.build.text.item14'), () async {
                        final r = await AgentBridge.openChromeExtensionsPage();
                        if (mounted)
                          setState(
                              () => _message = r['message']?.toString() ?? '');
                      }),
                      icon: const Icon(Icons.open_in_new_rounded),
                      label: const LText('browser.build.text.item15'),
                    ),
                    TextButton.icon(
                        onPressed: () => _run(tr('browser.build.text.item16'), _refresh),
                        icon: const Icon(Icons.refresh_rounded),
                        label: const LText('common.refresh')),
                  ]),
                  if (_working && !_firefoxAction)
                    const Padding(
                        padding: EdgeInsets.only(top: 14),
                        child: LinearProgressIndicator(minHeight: 2)),
                  if (_message.isNotEmpty && !_firefoxAction) AppNotice(_message),
                  const AppNotice('browser.build.text.item17'),
                ]),
          ),
          const SizedBox(height: 16),
          AppPanel(
            title: tr('browser.firefox.title'),
            subtitle: tr('browser.firefox.description'),
            icon: Icons.language_rounded,
            trailing: AppStatusBadge(
                firefoxReady ? tr('browser.build.text') : tr('browser.build.text.item2'),
                color: firefoxReady ? AppColors.green : AppColors.muted),
            child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              if (!kDebugMode) _browserSwitch('firefox', 'Firefox', busy),
              Text(firefoxReady ? tr('browser.firefox.ready') : tr('browser.firefox.pending'),
                  style: Theme.of(context).textTheme.bodySmall),
              if (firefoxId.isNotEmpty) ...[
                const SizedBox(height: 8),
                SelectableText(tr('browser.firefox.extensionId', args: {'extensionId': firefoxId}),
                    style: Theme.of(context).textTheme.bodySmall),
              ],
              const SizedBox(height: 14),
              Wrap(spacing: 10, runSpacing: 10, children: [
                FilledButton.icon(
                  onPressed: busy ? null : () => _run(tr('browser.firefox.install'), () async {
                    final r = await AgentBridge.installFirefoxHost();
                    if (!mounted) return;
                    setState(() => _message = r['message']?.toString() ?? '');
                    await _refresh();
                  }, firefox: true),
                  icon: const Icon(Icons.link_rounded),
                  label: const LText('browser.firefox.install'),
                ),
                OutlinedButton.icon(
                  onPressed: () => _run(tr('browser.firefox.open'), () async {
                    final r = await AgentBridge.openFirefoxDebuggingPage();
                    if (mounted) setState(() => _message = r['message']?.toString() ?? '');
                  }, firefox: true),
                  icon: const Icon(Icons.open_in_new_rounded),
                  label: const LText('browser.firefox.open'),
                ),
              ]),
              if (_working && _firefoxAction)
                const Padding(padding: EdgeInsets.only(top: 14), child: LinearProgressIndicator(minHeight: 2)),
              if (_message.isNotEmpty && _firefoxAction) AppNotice(_message),
            ]),
          ),
          const SizedBox(height: 16),
          Card(
              child: ExpansionTile(
            shape: const Border(),
            collapsedShape: const Border(),
            leading: const Icon(Icons.description_outlined),
            title: const LText('browser.build.text.item18'),
            childrenPadding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
            children: [
              Align(
                  alignment: Alignment.centerLeft,
                  child: SelectableText(
                    [
                      if (_host['extension_dir_path'] != null)
                        tr('browser.details.extensionDirectory', args: {'path': _host['extension_dir_path']}),
                      tr('browser.details.hostManifest', args: {'path': manifestOk ? tr('browser.labels.text') : tr('browser.labels.text.item2')}),
                      'Native Host: ${hostBinOk ? tr('browser.labels.text.item3') : tr('browser.labels.text.item4')}',
                      tr('browser.details.hostTrust', args: {'path': trustedHostOk ? tr('browser.labels.text.item5') : tr('browser.labels.text.item6')}),
                      tr('browser.details.hostVersion', args: {'version': hostCurrent ? tr('browser.labels.text.item7') : tr('browser.labels.text.item8')}),
                      tr('browser.details.manifestPath', args: {'path': hostPathMatch ? tr('browser.labels.text.item9') : tr('browser.labels.text.item10')}),
                      if (manifestId.isNotEmpty) tr('browser.details.manifestExtensionId', args: {'extensionId': manifestId}),
                      if (stored.isNotEmpty) tr('browser.details.savedExtensionId', args: {'extensionId': stored}),
                      tr('browser.firefox.manifest', args: {'path': firefoxManifestOk ? tr('browser.labels.text') : tr('browser.labels.text.item2')}),
                      if (firefoxManifestId.isNotEmpty)
                        tr('browser.firefox.manifestExtensionId', args: {'extensionId': firefoxManifestId}),
                    ].join('\n'),
                    style: const TextStyle(
                        fontSize: 12, fontFamily: 'monospace', height: 1.7),
                  ))
            ],
          )),
        ],
      ),
    );
  }
}

class _BrowserSyncSettingsPage extends StatefulWidget {
  const _BrowserSyncSettingsPage({required this.active});

  final bool active;

  @override
  State<_BrowserSyncSettingsPage> createState() => _BrowserSyncSettingsPageState();
}

class _BrowserSyncSettingsPageState extends State<_BrowserSyncSettingsPage> {
  Map<String, dynamic> _browserSource = {};
  String _browserPath = '', _sourceError = '';
  bool _refreshing = false;

  @override
  void initState() {
    super.initState();
    if (widget.active) _refresh();
  }

  @override
  void didUpdateWidget(covariant _BrowserSyncSettingsPage oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (widget.active && !oldWidget.active) _refresh();
  }

  Future<void> _refresh() async {
    if (!mounted || _refreshing) return;
    setState(() => _refreshing = true);
    try {
      final source = AgentBridge.payloadOf(await AgentBridge.request({'type': 'settings_sync_get', 'kind': 'browser'}));
      if (mounted) setState(() {
        _browserSource = Map<String, dynamic>.from(source['document'] as Map? ?? {});
        _browserPath = source['path']?.toString() ?? '';
        _sourceError = '';
      });
    } catch (_) {
      if (mounted) setState(() => _sourceError = tr('settings.sync.readFailed'));
    } finally {
      if (mounted) setState(() => _refreshing = false);
    }
  }

  Future<void> _showBrowserSource() {
    return showDialog<void>(context: context, builder: (context) => AlertDialog(
      title: const LText('settings.sync.source'),
      content: SizedBox(width: appEditDialogWidth(context), child: SingleChildScrollView(
        child: SelectableText(const JsonEncoder.withIndent('  ').convert(_browserSource)))),
      actions: [TextButton(onPressed: () => Navigator.pop(context), child: const LText('common.close'))],
    ));
  }

  @override
  Widget build(BuildContext context) => ListView(
    padding: const EdgeInsets.fromLTRB(24, 6, 24, 24),
    children: [_browserSettingsPanel()],
  );

  Widget _browserSettingsPanel() {
    final device = _browserSource['device_name']?.toString() ?? '';
    return AppPanel(
      title: tr('settings.sync.browser'),
      subtitle: tr('settings.sync.browserHelp'),
      icon: Icons.data_object_rounded,
      trailing: IconButton(onPressed: _refreshing ? null : _refresh,
        tooltip: tr('common.refresh'), icon: const Icon(Icons.refresh_rounded)),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        if (_sourceError.isNotEmpty) AppNotice(_sourceError)
        else if (_browserSource.isEmpty) const LText('settings.sync.noBrowser')
        else appFieldRows([
          AppFieldRow(label: tr('settings.sync.device'), child: SelectableText(device.isEmpty ? '—' : device)),
          AppFieldRow(label: tr('settings.sync.updated'),
            child: SelectableText(displayDateTime(_browserSource['updated_at_ms']))),
        ]),
        if (_browserPath.isNotEmpty) Padding(
          padding: const EdgeInsets.only(top: 8),
          child: SelectableText(_browserPath, style: Theme.of(context).textTheme.bodySmall),
        ),
        if (_sourceError.isEmpty && _browserSource.isNotEmpty)
          TextButton.icon(onPressed: _showBrowserSource,
            icon: const Icon(Icons.code_rounded), label: const LText('settings.sync.source')),
      ]),
    );
  }
}

class _StepTile extends StatelessWidget {
  const _StepTile(
      {required this.step,
      required this.title,
      required this.detail,
      required this.ok});

  final int step;
  final String title;
  final String detail;
  final bool ok;

  @override
  Widget build(BuildContext context) => Padding(
        padding: const EdgeInsets.symmetric(vertical: 10),
        child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Container(
            width: 30,
            height: 30,
            decoration: BoxDecoration(
                color: ok
                    ? AppColors.green.withValues(alpha: 0.08)
                    : AppColors.background,
                borderRadius: BorderRadius.circular(10)),
            child: Center(
                child: ok
                    ? Icon(Icons.check_rounded,
                        size: 17, color: AppColors.green)
                    : LText('$step',
                        style: TextStyle(
                            color: AppColors.muted,
                            fontWeight: FontWeight.w600))),
          ),
          const SizedBox(width: 14),
          Expanded(
              child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                Text(title, style: Theme.of(context).textTheme.titleMedium),
                const SizedBox(height: 4),
                Text(detail, style: Theme.of(context).textTheme.bodySmall),
              ])),
        ]),
      );
}
