import 'package:credpivot_macos/agent_bridge.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('credpivot/agent');
  const connection = '00000000-0000-4000-8000-000000000001';
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  test('App auto-connect passes only a public connection reference', () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return null;
    });
    expect(await AgentBridge.openSshConnection(connection), isNull);
    expect(calls, hasLength(1));
    expect(calls.single.method, 'openSshConnection');
    expect(calls.single.arguments, connection);
  });

  test('terminal command is obtained without preparing a bearer session',
      () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return 'credpivot-connect --vault fixture --connection $connection';
    });
    expect(await AgentBridge.terminalConnectCommand(connection),
        contains('--connection $connection'));
    expect(calls, hasLength(1));
    expect(calls.single.method, 'terminalConnectCommand');
    expect(calls.single.arguments, connection);
  });

  test('native launch failure does not fall back to the retired transport',
      () async {
    final calls = <MethodCall>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      throw PlatformException(
          code: 'terminal_connect', message: 'fixture unavailable');
    });
    await expectLater(AgentBridge.openSshConnection(connection),
        throwsA(isA<AgentException>()));
    expect(calls, hasLength(1));
    expect(calls.single.method, 'openSshConnection');
  });
}
