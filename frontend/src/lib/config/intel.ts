// mirrors shared/definitions/intel.py
export const INTEL_TABS = ['overview', 'dns', 'tls', 'email', 'cloud', 'third-party'] as const;
export type IntelTab = (typeof INTEL_TABS)[number];

export const INTEL_TAB_LABELS: Record<IntelTab, string> = {
	overview: 'Overview',
	dns: 'DNS intelligence',
	tls: 'TLS analysis',
	email: 'Email security',
	cloud: 'Cloud assets',
	'third-party': 'Third parties'
};

export const INTEL_STAGES = {
	dns: 'dns_intelligence',
	tls: 'tls_analysis',
	email: 'dns_posture',
	cloud: 'cloud_assets',
	'third-party': 'third_party_intel'
} as const;

export const HostTier = {
	CDN: 'cdn',
	CLOUD: 'cloud',
	DIRECT: 'direct',
	UNRESOLVED: 'unresolved'
} as const;

export const TIER_LABELS: Record<string, string> = {
	cdn: 'Behind a CDN or WAF',
	cloud: 'Cloud compute',
	direct: 'Own or hosting network',
	unresolved: 'Does not resolve'
};

export const TIER_SHORT: Record<string, string> = {
	cdn: 'CDN',
	cloud: 'Cloud',
	direct: 'Direct',
	unresolved: 'Unresolved'
};

export const GRADE_ORDER = ['A+', 'A', 'B', 'C', 'D', 'F'] as const;

/** Tone for a letter grade: good, fair or poor. */
export function gradeTone(grade: string | null | undefined): 'good' | 'fair' | 'poor' | 'none' {
	if (!grade) return 'none';
	if (grade === 'A+' || grade === 'A') return 'good';
	if (grade === 'B' || grade === 'C') return 'fair';
	return 'poor';
}

export const TLS_ISSUE_LABELS: Record<string, string> = {
	handshake_failed: 'Handshake failed',
	expired: 'Certificate expired',
	revoked: 'Certificate revoked',
	ssl3_enabled: 'SSL 3.0 accepted',
	insecure_cipher: 'Insecure cipher accepted',
	self_signed: 'Self-signed certificate',
	untrusted: 'Untrusted chain',
	name_mismatch: 'Name not on certificate',
	tls10_enabled: 'TLS 1.0 accepted',
	tls11_enabled: 'TLS 1.1 accepted',
	weak_cipher: 'Weak cipher accepted',
	weak_signature: 'Weak signature algorithm',
	not_yet_valid: 'Certificate not yet valid',
	expiring_soon: 'Expires within 30 days',
	no_tls13: 'No TLS 1.3',
	wildcard: 'Wildcard certificate'
};

export const TLS_ISSUE_SEVERITY: Record<string, 'high' | 'medium' | 'low' | 'info'> = {
	handshake_failed: 'medium',
	expired: 'high',
	revoked: 'high',
	ssl3_enabled: 'high',
	insecure_cipher: 'high',
	self_signed: 'medium',
	untrusted: 'medium',
	name_mismatch: 'medium',
	tls10_enabled: 'medium',
	tls11_enabled: 'medium',
	weak_cipher: 'low',
	weak_signature: 'medium',
	not_yet_valid: 'medium',
	expiring_soon: 'low',
	no_tls13: 'info',
	wildcard: 'info'
};

export const RESOURCE_LABELS: Record<string, string> = {
	cdn: 'CDN edge',
	object_storage: 'Object storage',
	load_balancer: 'Load balancer',
	serverless: 'Serverless',
	paas: 'Platform app',
	api_gateway: 'API gateway',
	traffic_manager: 'Traffic manager',
	compute: 'Compute',
	saas: 'Hosted service',
	other: 'Other'
};

export const CATEGORY_LABELS: Record<string, string> = {
	analytics: 'Analytics',
	advertising: 'Advertising',
	cdn: 'CDN and hosting',
	cloud: 'Cloud',
	email: 'Email',
	payments: 'Payments',
	identity: 'Identity',
	support: 'Support and chat',
	marketing: 'Marketing',
	monitoring: 'Monitoring',
	social: 'Social',
	fonts: 'Fonts and libraries',
	security: 'Security',
	collaboration: 'Collaboration',
	media: 'Media',
	maps: 'Maps',
	commerce: 'Commerce',
	devtools: 'Developer tools',
	ai: 'AI services'
};

export const SOURCE_LABELS: Record<string, string> = {
	csp: 'Content-Security-Policy',
	script: 'Scripts and assets',
	link: 'Crawled links',
	mx: 'MX record',
	spf: 'SPF include',
	cname: 'CNAME chain',
	header: 'Response header',
	txt_verification: 'Domain verification TXT',
	tenant_probe: 'Tenant probe'
};

export const VendorRisk = { HIGH: 'high', MEDIUM: 'medium', LOW: 'low' } as const;

export const RISK_LABELS: Record<string, string> = {
	high: 'High',
	medium: 'Medium',
	low: 'Low'
};
