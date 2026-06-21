// Typed response from the `/predict` endpoint of the phishing detection API.

enum RiskLevel { safe, low, medium, high }

RiskLevel _parseRiskLevel(String? raw) {
  switch (raw) {
    case 'high':
      return RiskLevel.high;
    case 'medium':
      return RiskLevel.medium;
    case 'low':
      return RiskLevel.low;
    case 'safe':
    default:
      return RiskLevel.safe;
  }
}

class DetectionResult {
  final String url;
  final bool isPhishing;
  final double confidence;
  final RiskLevel riskLevel;
  final List<String> flaggedFeatures;

  const DetectionResult({
    required this.url,
    required this.isPhishing,
    required this.confidence,
    required this.riskLevel,
    required this.flaggedFeatures,
  });

  factory DetectionResult.fromJson(Map<String, dynamic> json) {
    return DetectionResult(
      url: json['url'] as String? ?? '',
      isPhishing: json['is_phishing'] as bool? ?? false,
      confidence: (json['confidence'] as num?)?.toDouble() ?? 0.0,
      riskLevel: _parseRiskLevel(json['risk_level'] as String?),
      flaggedFeatures: (json['flagged_features'] as List<dynamic>? ?? [])
          .map((e) => e.toString())
          .toList(),
    );
  }

  String get riskLabel {
    switch (riskLevel) {
      case RiskLevel.high:
        return 'HIGH RISK';
      case RiskLevel.medium:
        return 'SUSPICIOUS';
      case RiskLevel.low:
        return 'LOW RISK';
      case RiskLevel.safe:
        return 'SAFE';
    }
  }
}
