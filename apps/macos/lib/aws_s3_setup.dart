import 'package:credpivot_aws_s3/credpivot_aws_s3.dart' show AwsS3Target;
import 'package:flutter/material.dart';

import 'app_ui.dart';
import 'aws_s3_sync.dart';
import 'cloud_channel_setup.dart' show cloudCredentialEntryReady;
import 'sync_scopes.dart' show defaultSyncDirectory;
import 'touch_id_gate.dart';

/// Do not prefill, serialize or retain credential text after this route closes.
Future<Map<String, dynamic>?> awsS3Configuration(
    BuildContext context, Map current,
    {bool bootstrap = false}) async {
  if (!await cloudCredentialEntryReady(context) || !context.mounted) return null;
  final previous = current['provider'] == awsS3Provider;
  final bound = !bootstrap && previous;
  final controllers = List.generate(7, (_) => TextEditingController());
  final [region, bucket, prefix, id, secret, token, account] = controllers;
  var channel = previous ? current['channel'] as String : 'aws';
  account.text = previous ? (current['account_id'] as String? ?? '') : '';
  region.text = previous ? current['region'] as String : '';
  bucket.text = previous ? current['bucket'] as String : '';
  prefix.text = previous ? current['prefix'] as String : defaultSyncDirectory;
  int generation = 0;
  final life = AppLifecycleListener(onStateChange: (s) {
    if (s == AppLifecycleState.paused ||
        s == AppLifecycleState.hidden ||
        s == AppLifecycleState.detached) {
      generation++;
      id.clear();
      secret.clear();
      token.clear();
    }
  });
  String? error;
  bool busy = false;
  ModalRoute<Map<String, dynamic>>? route;
  try {
    final result = await showDialog<Map<String, dynamic>>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) {
          route ??= ModalRoute.of<Map<String, dynamic>>(ctx);
          return StatefulBuilder(builder: (ctx, update) {
            Widget field(String key, TextEditingController text,
                    {bool hidden = false, bool disabled = false}) =>
                Padding(
                    padding: const EdgeInsets.symmetric(vertical: 5),
                    child: TextField(
                        controller: text,
                        enabled: !busy && !disabled,
                        obscureText: hidden,
                        autocorrect: false,
                        enableSuggestions: false,
                        autofillHints: const [],
                        decoration: InputDecoration(labelText: tr(key))));
            return AlertDialog(
                title: const LText('sync.s3.title'),
                content: SizedBox(
                    width: 440,
                    child: SingleChildScrollView(
                        child: Column(
                            mainAxisSize: MainAxisSize.min,
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                          DropdownButtonFormField<String>(
                              initialValue: channel,
                              decoration: InputDecoration(
                                  labelText: tr('sync.s3.channel')),
                              items: const [
                                DropdownMenuItem(
                                    value: 'aws',
                                    child: Text('Amazon Web Services (AWS)')),
                                DropdownMenuItem(
                                    value: 'r2', child: Text('Cloudflare R2'))
                              ],
                              onChanged: busy || bound
                                  ? null
                                  : (v) {
                                      if (v != null && v != channel)
                                        update(() {
                                          channel = v;
                                          error = null;
                                          id.clear();
                                          secret.clear();
                                          token.clear();
                                        });
                                    }),
                          const SizedBox(height: 8),
                          LText(bootstrap
                              ? 'sync.s3.bootstrapHelp'
                              : 'sync.s3.setupHelp'),
                          if (channel == 'aws')
                            field('sync.s3.region', region, disabled: bound)
                          else
                            field('sync.s3.r2Account', account,
                                disabled: bound),
                          field('sync.s3.bucket', bucket, disabled: bound),
                          field('sync.s3.prefix', prefix, disabled: bound),
                          field('sync.s3.access', id, hidden: true),
                          field('sync.s3.secret', secret, hidden: true),
                          field('sync.s3.token', token, hidden: true),
                          if (bound) const LText('sync.s3.rotate'),
                          if (error != null) AppNotice(error!),
                        ]))),
                actions: [
                  TextButton(
                      onPressed: busy ? null : () => Navigator.pop(ctx),
                      child: const LText('common.cancel')),
                  FilledButton(
                      onPressed: busy
                          ? null
                          : () async {
                              final epoch = generation;
                              final AwsS3Target target;
                              try {
                                target = AwsS3Target(
                                    channel: channel,
                                    accountId: channel == 'r2'
                                        ? account.text.trim()
                                        : null,
                                    region: channel == 'r2'
                                        ? 'auto'
                                        : region.text.trim(),
                                    bucket: bucket.text.trim(),
                                    prefix: prefix.text.trim());
                              } catch (_) {
                                update(() => error = tr('sync.s3.targetError'));
                                return;
                              }
                              final provided = id.text.isNotEmpty ||
                                  secret.text.isNotEmpty ||
                                  token.text.isNotEmpty;
                              final draft = provided
                                  ? S3DraftCredentials(
                                      id.text.trim(), secret.text, token.text)
                                  : null;
                              if ((draft == null && !bound) ||
                                  (draft != null && !draft.valid)) {
                                update(() =>
                                    error = tr('sync.s3.credentialsError'));
                                return;
                              }
                              update(() {
                                busy = true;
                                error = null;
                              });
                              try {
                                if ((!bootstrap &&
                                        !await requireTouchId(ctx,
                                            reason: 'sync.auth.configure')) ||
                                    !ctx.mounted ||
                                    epoch != generation) {
                                  return;
                                }
                                Navigator.pop(ctx, <String, dynamic>{
                                  'provider': awsS3Provider,
                                  'channel': target.channel,
                                  if (target.accountId != null)
                                    'account_id': target.accountId,
                                  'region': target.region,
                                  'bucket': target.bucket,
                                  'prefix': target.prefix,
                                  'location': target.location,
                                  if (draft != null) 's3_credentials': draft
                                });
                              } finally {
                                if (ctx.mounted) update(() => busy = false);
                              }
                            },
                      child: LText(bootstrap
                          ? 'common.continue'
                          : 'sync.configure.save')),
                ]);
          });
        });
    await route?.completed;
    return result;
  } finally {
    life.dispose();
    for (final c in controllers) {
      c.clear();
      c.dispose();
    }
  }
}
