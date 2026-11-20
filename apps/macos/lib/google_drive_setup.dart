import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'app_ui.dart';
import 'google_drive_sync.dart';
import 'touch_id_gate.dart';

Future<Map<String, dynamic>?> googleDriveConfiguration(
    BuildContext context, Map<String, dynamic> stored, {required bool bootstrap}) {
  return showDialog<Map<String, dynamic>>(context: context, barrierDismissible: false,
      builder: (_) => _GoogleDriveSetup(stored: stored, bootstrap: bootstrap));
}

class _GoogleDriveSetup extends StatefulWidget {
  const _GoogleDriveSetup({required this.stored, required this.bootstrap});

  final Map<String, dynamic> stored;
  final bool bootstrap;

  @override
  State<_GoogleDriveSetup> createState() => _GoogleDriveSetupState();
}

class _GoogleDriveSetupState extends State<_GoogleDriveSetup> {
  final drive = GoogleDriveSync.instance;
  GoogleDriveConnection? connection;
  List<Map<String, dynamic>> folders = [];
  String? selected;
  String error = '';
  bool busy = false;

  bool get editing => !widget.bootstrap && widget.stored['provider'] == googleDriveProvider;

  Future<void> authorize() async {
    setState(() {
      busy = true;
      error = '';
      connection = null;
      folders = [];
      selected = null;
    });
    try {
      final session = await drive.authorize(email: widget.stored['account_email'] as String?);
      if (editing && session.accountId != widget.stored['account_id']) {
        throw GoogleDriveSync.error('sync.googleDrive.accountMismatch');
      }
      final choices = await drive.folders(session);
      if (editing && !choices.any((value) => value['location'] == widget.stored['location'])) {
        throw GoogleDriveSync.error('sync.googleDrive.folderMissing');
      }
      if (!mounted) return;
      setState(() {
        connection = session;
        folders = choices;
        selected = editing
            ? widget.stored['folder_id'] as String
            : choices.length == 1 ? choices.single['folder_id'] as String : null;
      });
    } catch (problem) {
      if (mounted) setState(() => error = _message(problem));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  String _message(Object problem) => problem is PlatformException
      ? problem.message ?? tr(problem.code)
      : tr('sync.errors.operation');

  Future<void> finish({required bool create}) async {
    final session = connection;
    if (session == null || (!create && selected == null)) return;
    setState(() { busy = true; error = ''; });
    try {
      final folder = create
          ? await drive.createFolder(session, 'CredPivot')
          : folders.firstWhere((value) => value['folder_id'] == selected);
      if (!mounted) return;
      if (!widget.bootstrap && !await requireTouchId(context, reason: 'sync.auth.configure')) return;
      if (mounted) Navigator.pop(context, {
        ...folder,
        if (editing) 'automatic': widget.stored['automatic'],
        if (editing) 'interval_seconds': widget.stored['interval_seconds'],
        'drive_connection': session,
      });
    } catch (problem) {
      if (mounted) setState(() => error = _message(problem));
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !busy,
    child: AppEditDialog(
      title: const LText('sync.providers.googleDrive'),
      content: SizedBox(
        width: appEditDialogWidth(context),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const LText('sync.googleDrive.permission'),
              if (!GoogleDriveSync.available) AppNotice(tr('sync.googleDrive.buildConfig')),
              if (busy) ...[const SizedBox(height: 12), const LinearProgressIndicator()],
              if (error.isNotEmpty) ...[const SizedBox(height: 12), AppNotice(error)],
              if (connection != null) ...[
                const SizedBox(height: 12),
                Text(connection!.email),
                if (folders.isEmpty) ...[
                  const SizedBox(height: 12),
                  const LText('sync.googleDrive.noFolders'),
                ],
                if (folders.isNotEmpty && !editing) ...[
                  const SizedBox(height: 12),
                  DropdownButtonFormField<String>(
                    initialValue: selected,
                    isExpanded: true,
                    decoration: InputDecoration(labelText: tr('sync.googleDrive.folder')),
                    items: folders.map((folder) {
                      final id = folder['folder_id'] as String;
                      final suffix = id.length > 8 ? id.substring(id.length - 8) : id;
                      return DropdownMenuItem(value: id,
                        child: Text("${folder['label']} · $suffix", overflow: TextOverflow.ellipsis));
                    }).toList(),
                    onChanged: busy ? null : (value) => setState(() => selected = value),
                  ),
                ],
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () {
            if (busy) drive.cancel();
            Navigator.pop(context);
          },
          child: const LText('common.cancel'),
        ),
        if (connection == null || !editing)
          OutlinedButton(
            onPressed: busy || !GoogleDriveSync.available ? null : authorize,
            child: const LText('sync.googleDrive.authorize'),
          ),
        if (!widget.bootstrap && !editing && connection != null)
          OutlinedButton(
            onPressed: busy ? null : () => finish(create: true),
            child: const LText('sync.googleDrive.create'),
          ),
        if (selected != null)
          FilledButton(
            onPressed: busy ? null : () => finish(create: false),
            child: LText(widget.bootstrap ? 'common.continue' : 'common.save'),
          ),
      ],
    ),
  );
}
