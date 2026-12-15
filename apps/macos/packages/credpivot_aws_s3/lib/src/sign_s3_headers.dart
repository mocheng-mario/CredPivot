import 'package:aws_common/aws_common.dart';
import 'package:aws_signature_v4/aws_signature_v4.dart';

// Internal: the store constructs the regional S3 URI and closed set of headers.
Future<Map<String, String>> signS3Headers({
  required AWSCredentials credentials,
  required String region,
  required DateTime now,
  required AWSHttpMethod method,
  required Uri uri,
  required Map<String, String> headers,
  required List<int> body,
}) async {
  final request = AWSHttpRequest(
    method: method,
    uri: uri,
    headers: headers,
    body: body,
    followRedirects: false,
    maxRedirects: 0,
  );
  final signer = AWSSigV4Signer(
    credentialsProvider: AWSCredentialsProvider(credentials),
  );
  final signed = await signer.sign(
    request,
    credentialScope: AWSCredentialScope(
      dateTime: AWSDateTime(now),
      region: region,
      service: AWSService.s3,
    ),
    serviceConfiguration: S3ServiceConfiguration(
      signPayload: true,
      chunked: false,
    ),
  );
  return signed.headers;
}

/// Only the SigV4 query is handed to Rust. It chooses the official origin and key itself.
Future<String> signS3ReadQuery(
  AWSCredentials credentials,
  String region,
  DateTime now,
  Uri uri,
) async {
  final url =
      await AWSSigV4Signer(
        credentialsProvider: AWSCredentialsProvider(credentials),
      ).presign(
        AWSHttpRequest(
          method: AWSHttpMethod.get,
          uri: uri,
          followRedirects: false,
          maxRedirects: 0,
        ),
        credentialScope: AWSCredentialScope(
          dateTime: AWSDateTime(now),
          region: region,
          service: AWSService.s3,
        ),
        serviceConfiguration: S3ServiceConfiguration(
          signPayload: false,
          chunked: false,
        ),
        expiresIn: const Duration(seconds: 90),
      );
  return url.query;
}
