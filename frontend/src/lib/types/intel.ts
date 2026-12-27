// mirrors shared/models/intel.py
export interface IntelCount {
	key: string;
	label: string;
	count: number;
}

export interface DnsIntelHost {
	id: string;
	scan_id: string;
	target_id: string;
	host: string;
	zone: string | null;
	a: string[];
	aaaa: string[];
	cname_chain: string[];
	ptr: string[];
	tier: string;
	tier_reason: string;
	provider: string | null;
	asn: number | null;
	asn_org: string | null;
	dangling: boolean;
	dangling_target: string | null;
}

export interface DnsIntelSummary {
	covered: boolean;
	hosts: number;
	resolving: number;
	dangling: number;
	tiers: IntelCount[];
	providers: IntelCount[];
	rows: DnsIntelHost[];
}

export interface TlsEndpoint {
	id: string;
	scan_id: string;
	target_id: string;
	host: string;
	port: number;
	ip: string | null;
	reached: boolean;
	tls_version: string | null;
	cipher: string | null;
	versions: string[];
	weak_ciphers: string[];
	insecure_ciphers: string[];
	subject_cn: string | null;
	sans: string[];
	issuer: string | null;
	signature_algorithm: string | null;
	not_after: string | null;
	days_left: number | null;
	self_signed: boolean;
	wildcard: boolean;
	grade: string;
	issues: string[];
	source: string;
}

export interface TlsSummary {
	covered: boolean;
	endpoints: number;
	expiring: number;
	expired: number;
	deprecated: number;
	grades: IntelCount[];
	issues: IntelCount[];
	issuers: IntelCount[];
	rows: TlsEndpoint[];
}

export interface CloudAsset {
	id: string;
	scan_id: string;
	target_id: string;
	host: string;
	provider: string;
	service: string;
	resource_type: string;
	shielded: boolean;
	shield: string | null;
	origin_exposed: boolean;
	load_balancer: string | null;
	storage: string | null;
	ips: string[];
	evidence: string[];
}

export interface CloudSummary {
	covered: boolean;
	assets: number;
	shielded: number;
	origin_exposed: number;
	storage: number;
	providers: IntelCount[];
	resources: IntelCount[];
	rows: CloudAsset[];
}

export interface ThirdPartyVendor {
	id: string;
	scan_id: string;
	target_id: string;
	service: string;
	category: string;
	risk: string;
	tenant: boolean;
	domains: string[];
	sources: string[];
	seen_on: string[];
	url: string | null;
	status_code: number | null;
}

export interface ThirdPartySummary {
	covered: boolean;
	vendors: number;
	high_risk: number;
	tenants: number;
	categories: IntelCount[];
	sources: IntelCount[];
	rows: ThirdPartyVendor[];
}

export interface IntelOverview {
	dns: DnsIntelSummary;
	tls: TlsSummary;
	cloud: CloudSummary;
	third_party: ThirdPartySummary;
}
