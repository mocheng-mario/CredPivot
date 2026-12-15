import 'dart:math';
import 'package:flutter/material.dart';
import 'agent_bridge.dart';
import 'app_ui.dart';

Map<String, dynamic> newWebsiteRule([String uri = '']) => {
  'id': List.generate(16, (_) => Random.secure().nextInt(256).toRadixString(16).padLeft(2, '0')).join(),
  'uri': uri, 'match_mode': 'exact_origin',
};

Future<String?> websiteRulesError(List<Map<String, dynamic>> rules, {bool matchingEnabled = true}) async {
  try {
    // A distinct action also makes older agents reject, rather than ignore, the switch.
    await AgentBridge.manage({'action': 'website_settings_test', 'rules': rules, 'website_matching_enabled': matchingEnabled});
    return null;
  } on AgentException catch (e) {
    return e.message;
  }
}

/// 编辑与测试共用 Agent 的匹配器，不在 Dart 中另写一套正则规则。
class WebsiteRulesEditor extends StatefulWidget {
  const WebsiteRulesEditor({super.key, required this.rules, required this.matchingEnabled,
    required this.onMatchingChanged, this.enabled = true, this.onChanged, this.onRemove,
    this.emptyMessageKey = 'websiteRules.emptyLogin'});
  final List<Map<String, dynamic>> rules;
  final bool matchingEnabled;
  final ValueChanged<bool> onMatchingChanged;
  final String emptyMessageKey;
  final bool enabled;
  final VoidCallback? onChanged;
  final Future<bool> Function(String)? onRemove;
  @override
  State<WebsiteRulesEditor> createState() => _WebsiteRulesEditorState();
}

class _WebsiteRulesEditorState extends State<WebsiteRulesEditor> {
  final target = TextEditingController();
  final modes = const {
    'exact_origin': 'websiteRules.modes.exact',
    'wildcard': 'websiteRules.modes.wildcard',
    'regex': 'websiteRules.modes.regex',
    'never': 'websiteRules.Function.text',
    'bitwarden_default': 'websiteRules.Function.text.item2',
  };
  int revision = 0;
  bool testing = false;
  Map<String, dynamic>? result;
  String error = '';

  @override
  void dispose() { target.dispose(); super.dispose(); }

  void changed() {
    revision++;
    setState(() { result = null; error = ''; });
    widget.onChanged?.call();
  }

  bool isActive(Map<String, dynamic> rule) =>
      rule['match_mode'] != 'never' && modes.containsKey(rule['match_mode']);

  String? restorableMode(Map<String, dynamic> rule) {
    final mode = rule['match_mode']?.toString() ?? '';
    if (!mode.startsWith('inactive_')) return null;
    final original = mode.substring('inactive_'.length);
    return original != 'never' && modes.containsKey(original) ? original : null;
  }

  String editingMode(Map<String, dynamic> rule) =>
      restorableMode(rule) ?? rule['match_mode']?.toString() ?? '';

  String inactiveLabel(Map<String, dynamic> rule) {
    final original = restorableMode(rule);
    return original == null ? tr('websiteRules.build.text.item3')
        : tr('websiteRules.pausedMode', args: {'mode': tr(modes[original]!)});
  }

  void pauseRule(Map<String, dynamic> rule) {
    if (isActive(rule)) rule['match_mode'] = 'inactive_${rule['match_mode']}';
  }

  @override
  void didUpdateWidget(covariant WebsiteRulesEditor oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.matchingEnabled != widget.matchingEnabled || !identical(oldWidget.rules, widget.rules)) {
      revision++;
      result = null;
      error = '';
    }
  }

  void changeMatching(bool value) {
    if (!widget.enabled) return;
    widget.onMatchingChanged(value);
    changed();
  }

  Future<void> test() async {
    if (testing || target.text.trim().isEmpty) return;
    final version = revision;
    // 固定本次输入，等待响应期间编辑规则时不能显示过时的测试结果。
    final rules = widget.rules.map((rule) => Map<String, dynamic>.from(rule)).toList();
    setState(() { testing = true; result = null; error = ''; });
    try {
      final response = await AgentBridge.manage({'action': 'website_settings_test', 'rules': rules,
        'website_matching_enabled': widget.matchingEnabled, 'target': target.text.trim()});
      if (mounted && version == revision) setState(() => result = response);
    } on AgentException catch (e) {
      if (mounted && version == revision) setState(() => error = e.message);
    } catch (_) {
      if (mounted && version == revision) setState(() => error = tr('websiteRules.test.text'));
    } finally {
      if (mounted) setState(() => testing = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final checks = (result?['results'] as List? ?? []).cast<Map>();
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, mainAxisSize: MainAxisSize.min, children: [
      LText('websiteRules.title', style: Theme.of(context).textTheme.titleMedium),
      SwitchListTile(
        key: const ValueKey('website-matching-enabled'),
        contentPadding: EdgeInsets.zero,
        title: const LText('websiteRules.enabled'),
        value: widget.matchingEnabled,
        onChanged: widget.enabled ? changeMatching : null,
      ),
      const LText('websiteRules.build.text', style: TextStyle(fontSize: 12)),
      const SizedBox(height: 6),
      LText(!widget.matchingEnabled ? 'websiteRules.disabledHelp' : widget.rules.isEmpty
          ? widget.emptyMessageKey : 'websiteRules.enabledHelp', style: TextStyle(fontSize: 12, color: AppColors.muted)),
      const SizedBox(height: 12),
      for (var index = 0; index < widget.rules.length; index++) ...[
        Container(
          key: ObjectKey(widget.rules[index]),
          margin: const EdgeInsets.only(bottom: 12),
          padding: const EdgeInsets.all(14),
          decoration: BoxDecoration(border: Border.all(color: AppColors.border), borderRadius: BorderRadius.circular(12)),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Row(children: [
              Expanded(child: LText('websiteRules.editor.index', args: {'index': index + 1}, style: const TextStyle(fontWeight: FontWeight.w600))),
              SizedBox(width: 180, child: AppFieldRow(label: tr('websiteRules.fields.mode'), child: DropdownButtonFormField<String>(
                isExpanded: true,
                value: widget.rules[index]['match_mode']?.toString() ?? 'exact_origin',
                decoration: InputDecoration(),
                items: [
                  for (final entry in modes.entries)
                    if (entry.key != 'never' || restorableMode(widget.rules[index]) == null)
                      DropdownMenuItem(value: entry.key, child: LText(entry.value)),
                  if (!modes.containsKey(widget.rules[index]['match_mode'])) DropdownMenuItem(value: widget.rules[index]['match_mode']?.toString() ?? '', child: Text(inactiveLabel(widget.rules[index]), overflow: TextOverflow.ellipsis)),
                ],
                onChanged: !widget.enabled ? null : (value) {
                  if (value == null) return;
                  final rule = widget.rules[index];
                  if (value == 'never' && (isActive(rule) || restorableMode(rule) != null)) {
                    pauseRule(rule);
                  } else {
                    rule['match_mode'] = value;
                  }
                  changed();
                },
              ))),
              IconButton(tooltip: tr('websiteRules.build.text.item4'), onPressed: !widget.enabled ? null : () async {
                final rule = widget.rules[index];
                if (widget.onRemove != null && !await widget.onRemove!(rule['id'].toString())) return;
                if (!mounted) return;
                widget.rules.remove(rule); changed();
              }, icon: const Icon(Icons.close)),
            ]),
            if (restorableMode(widget.rules[index]) != null) Align(alignment: Alignment.centerLeft, child: TextButton.icon(
              key: ValueKey('restore-website-rule-${widget.rules[index]['id']}'),
              onPressed: !widget.enabled ? null : () {
                widget.rules[index]['match_mode'] = restorableMode(widget.rules[index])!;
                changed();
              },
              icon: const Icon(Icons.play_circle_outline), label: const LText('websiteRules.restore'),
            )),
            const SizedBox(height: 12),
            AppFieldRow(label: tr(editingMode(widget.rules[index]) == 'regex' ? 'websiteRules.modes.regex' : 'websiteRules.fields.address'), help: editingMode(widget.rules[index]) == 'regex' ? tr('websiteRules.build.text.item5') : editingMode(widget.rules[index]) == 'wildcard' ? tr('websiteRules.build.text.item6') : editingMode(widget.rules[index]) == 'exact_origin' || editingMode(widget.rules[index]) == 'bitwarden_default' ? tr('websiteRules.build.text.item7') : null, child: TextFormField(
              enabled: widget.enabled,
              initialValue: widget.rules[index]['uri']?.toString() ?? '',
              decoration: InputDecoration(hintText: editingMode(widget.rules[index]) == 'regex' ? r'https://(login|sso)\.example\.com' : editingMode(widget.rules[index]) == 'wildcard' ? 'https://*.example.com' : 'https://example.com'),
              onChanged: (value) { widget.rules[index]['uri'] = value; changed(); },
            )),
            if (index < checks.length) Padding(padding: const EdgeInsets.only(top: 8), child: LText(
              checks[index]['error']?.toString() ?? (checks[index]['inactive'] == true ? tr('websiteRules.build.text.item8') : checks[index]['matched'] == true ? tr('websiteRules.match') : tr('websiteRules.noMatch')),
              style: TextStyle(fontSize: 12, color: checks[index]['error'] != null ? Theme.of(context).colorScheme.error : checks[index]['matched'] == true ? AppColors.green : AppColors.muted),
            )),
          ]),
        ),
      ],
      Align(alignment: Alignment.centerLeft, child: TextButton.icon(
        onPressed: !widget.enabled || widget.rules.length >= 100 ? null : () { widget.rules.add(newWebsiteRule()); changed(); },
        icon: const Icon(Icons.add), label: const LText('websiteRules.build.text.item9'),
      )),
      const SizedBox(height: 12),
      Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Expanded(child: AppFieldRow(label: tr('websiteRules.build.text.item10'), child: TextField(controller: target, enabled: widget.enabled, decoration: InputDecoration(hintText: 'https://login.example.com'), onChanged: (_) => changed(), onSubmitted: (_) => test()))),
        const SizedBox(width: 12),
        OutlinedButton(onPressed: !widget.enabled || testing || target.text.trim().isEmpty ? null : test, child: LText(testing ? tr('websiteRules.build.text.item11') : tr('websiteRules.build.text.item12'))),
      ]),
      if (result != null) Padding(padding: const EdgeInsets.only(top: 12), child: LText('websiteRules.test.result', args: {'result': result!['matched'] == true ? tr('websiteRules.labels.text') : tr('websiteRules.labels.text.item2'), 'origin': result!['origin']}, style: TextStyle(color: result!['matched'] == true ? AppColors.green : AppColors.muted))),
      if (error.isNotEmpty) Padding(padding: const EdgeInsets.only(top: 12), child: Text(error, style: TextStyle(color: Theme.of(context).colorScheme.error))),
    ]);
  }
}
