import 'dart:io';
import 'package:flutter/foundation.dart' show kDebugMode;
import 'package:flutter/material.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';

const defaultSyncDirectory = kDebugMode ? 'CredPivot_Debug' : 'CredPivot';

const syncScopeNames = {
  'vault': 'sync.scope.vault', 'browser': 'settings.sync.browser',
  'macos': 'settings.sync.macos', 'android': 'sync.scope.android',
};

Map<String, dynamic> defaultSyncScopes() => {
  for (final kind in syncScopeNames.keys) kind: {'download': kind == 'vault', 'upload': kind == 'vault'},
};
bool scopeSupported(String kind) => kind == 'vault' ||
    (!Platform.isAndroid && kind == 'browser');
bool scopeEnabled(Map<String, dynamic> policy, String kind, String direction) =>
    (policy[kind] as Map?)?[direction] == true;
bool sameSyncScopes(Map<String, dynamic> left, Map<String, dynamic> right) =>
    syncScopeNames.keys.every((kind) => ['download', 'upload'].every((direction) =>
      scopeEnabled(left, kind, direction) == scopeEnabled(right, kind, direction)));

Future<Map<String, dynamic>> loadSyncScopes([String location = '']) async =>
    Map<String, dynamic>.from(AgentBridge.payloadOf(await AgentBridge.request({
      'type': 'sync_policy_get', 'location': location,
    }))['policy'] as Map);

Future<void> saveSyncScopes(String location, Map<String, dynamic> policy) async {
  await AgentBridge.request({'type': 'sync_policy_set', 'location': location, 'policy': policy});
}

class SyncScopeTable extends StatelessWidget {
  const SyncScopeTable({super.key, required this.policy, this.onChanged});
  final Map<String, dynamic> policy;
  final ValueChanged<Map<String, dynamic>>? onChanged;
  void change(String kind, String direction, bool enabled) {
    final next = {for (final entry in policy.entries) entry.key: Map<String, dynamic>.from(entry.value as Map)};
    next[kind]![direction] = enabled;
    if (direction == 'upload' && enabled) next[kind]!['download'] = true;
    if (direction == 'download' && !enabled) next[kind]!['upload'] = false;
    onChanged?.call(next);
  }

  Widget _androidModes() {
    final selected = scopeEnabled(policy, 'vault', 'upload') ? 'both'
        : scopeEnabled(policy, 'vault', 'download') ? 'download' : 'off';
    return RadioGroup<String>(
      groupValue: selected,
      onChanged: (mode) {
        if (mode == null || mode == selected || onChanged == null) return;
        final next = {for (final entry in policy.entries) entry.key: Map<String, dynamic>.from(entry.value as Map)};
        final vault = next.putIfAbsent('vault', () => <String, dynamic>{});
        vault['download'] = mode != 'off';
        vault['upload'] = mode == 'both';
        onChanged?.call(next);
      },
      child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        const LText('sync.scope.androidModeHelp'),
        const SizedBox(height: 12),
        for (final mode in ['off', 'download', 'both'])
          Padding(padding: const EdgeInsets.only(bottom: 8), child: Card(
            clipBehavior: Clip.antiAlias,
            color: mode == selected ? AppColors.selected : null,
            child: RadioListTile<String>(
              value: mode,
              enabled: onChanged != null,
              selected: mode == selected,
              title: LText('sync.scope.androidMode.$mode'),
            ),
          )),
      ]),
    );
  }

  @override
  Widget build(BuildContext context) => Platform.isAndroid ? _androidModes() : Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
    const LText('sync.scope.help'),
    const SizedBox(height: 12),
    Table(columnWidths: const {1: FixedColumnWidth(72), 2: FixedColumnWidth(72)},
      defaultVerticalAlignment: TableCellVerticalAlignment.middle, children: [
      const TableRow(children: [SizedBox(), Center(child: LText('sync.scope.download')), Center(child: LText('sync.scope.upload'))]),
      for (final entry in syncScopeNames.entries.where((entry) => scopeSupported(entry.key))) TableRow(children: [
        Padding(padding: const EdgeInsets.symmetric(vertical: 8), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          LText(entry.value),
        ])),
        for (final direction in ['download', 'upload']) Center(child: Checkbox(
          value: scopeEnabled(policy, entry.key, direction),
          onChanged: onChanged == null || !scopeSupported(entry.key) ? null : (value) => change(entry.key, direction, value == true),
        )),
      ]),
    ]),
  ]);
}

Future<Map<String, dynamic>?> chooseSyncScopes(BuildContext context, Map<String, dynamic> initial, {bool requireVaultDownload = false}) {
  var draft = {for (final entry in initial.entries) entry.key: Map<String, dynamic>.from(entry.value as Map)};
  return showDialog<Map<String, dynamic>>(context: context, builder: (context) => StatefulBuilder(
    builder: (context, update) => AlertDialog(title: const LText('sync.scope.title'),
      content: SizedBox(width: 520, child: SingleChildScrollView(child: Column(mainAxisSize: MainAxisSize.min, children: [
        if (requireVaultDownload) const LText('sync.scope.restoreDownload'),
        SyncScopeTable(
        policy: draft, onChanged: (value) => update(() => draft = {
          for (final entry in value.entries) entry.key: Map<String, dynamic>.from(entry.value as Map),
        }),
      )]))),
      actions: [TextButton(onPressed: () => Navigator.pop(context), child: const LText('common.cancel')),
        FilledButton(onPressed: requireVaultDownload && !scopeEnabled(draft, 'vault', 'download') ? null :
          () => Navigator.pop(context, draft), child: const LText('common.continue'))],
    ),
  ));
}

Future<Map<String, dynamic>?> chooseSavedSyncScopes(BuildContext context, {String location = '', bool requireVaultDownload = false}) async {
  try {
    final policy = await loadSyncScopes(location);
    if (!context.mounted) return null;
    return await chooseSyncScopes(context, policy, requireVaultDownload: requireVaultDownload);
  } catch (_) {
    if (context.mounted) await showDialog<void>(context: context, builder: (context) => AlertDialog(
      title: const LText('sync.scope.title'), content: const LText('sync.policy.invalid'),
      actions: [TextButton(onPressed: () => Navigator.pop(context), child: const LText('common.close'))],
    ));
    return null;
  }
}
