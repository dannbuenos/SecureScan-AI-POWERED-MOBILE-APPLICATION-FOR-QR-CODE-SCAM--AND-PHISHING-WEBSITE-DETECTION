/// Backend API configuration.
///
/// The Flutter app and the FastAPI backend typically run on different
/// devices during a demo (phone + laptop on the same Wi-Fi).
///
/// Replace [baseUrl] with your laptop's LAN IP address:
///   Windows : run `ipconfig` and look for "IPv4 Address"
///   macOS   : run `ifconfig | grep inet` or check System Preferences > Network
///   Linux   : run `hostname -I` or `ip addr`
///
/// Example: `http://192.168.1.42:8080`
///
/// On an Android emulator running on the same host, use `http://10.0.2.2:8080`.
/// On the iOS simulator, `http://localhost:8080` works.
class ApiConfig {
  ApiConfig._();

  /// Base URL of the FastAPI backend. Change this to your laptop's LAN IP.
  static const String baseUrl = 'http://172.20.10.2:8080';

  /// HTTP timeout for all requests to the backend.
  static const Duration timeout = Duration(seconds: 10);
}
