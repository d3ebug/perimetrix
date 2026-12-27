"""Catalogs behind DNS intelligence, TLS analysis, cloud assets and third parties.

Every list here is plain public knowledge (provider hostnames, published ASNs,
vendor domains) written for PERIMETRIX. Matching is done on lower-cased names.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

DNS_INTEL_STAGE = "dns_intelligence"
TLS_ANALYSIS_STAGE = "tls_analysis"
CLOUD_ASSETS_STAGE = "cloud_assets"
THIRD_PARTY_STAGE = "third_party_intel"

MAX_HOSTS_PER_SCAN = 20_000
MAX_ENDPOINTS_PER_SCAN = 5_000
MAX_CNAME_DEPTH = 10
MAX_NAME_LENGTH = 500
MAX_LABEL_LENGTH = 120
MAX_LIST_ITEMS = 50
MAX_VENDORS_PER_SCAN = 2_000
MAX_SEEN_ON = 25
EXPIRY_WARNING_DAYS = 30


# ---------------------------------------------------------------- DNS tiers


class HostTier(StrEnum):
    """Where a name lands: behind an edge, on cloud compute, or on its own network."""

    CDN = "cdn"
    CLOUD = "cloud"
    DIRECT = "direct"
    UNRESOLVED = "unresolved"


TIER_LABELS: dict[str, str] = {
    HostTier.CDN.value: "Behind a CDN or WAF",
    HostTier.CLOUD.value: "Cloud compute",
    HostTier.DIRECT.value: "Own or hosting network",
    HostTier.UNRESOLVED.value: "Does not resolve",
}


class TierReason(StrEnum):
    CNAME = "cname"
    ASN = "asn"
    CDNCHECK = "cdncheck"
    NONE = "none"


# Published autonomous systems of the large edge networks. Cloud wins over CDN
# when an address sits in both, because compute there takes a full scan.
CDN_ASNS: dict[int, str] = {
    13335: "Cloudflare",
    209242: "Cloudflare",
    20940: "Akamai",
    16625: "Akamai",
    12222: "Akamai",
    21342: "Akamai",
    54113: "Fastly",
    60068: "CDN77",
    22822: "Edgio",
    15133: "Edgio",
    13414: "Twitter edge",
    19551: "Imperva",
    62571: "Imperva",
    30148: "Sucuri",
    32934: "Meta edge",
    396986: "Bunny",
    200325: "Bunny",
    55429: "StackPath",
    33438: "StackPath",
    35994: "Akamai",
    23286: "Akamai",
    43989: "Gcore",
    199524: "Gcore",
    202623: "Gcore",
}

CLOUD_ASNS: dict[int, str] = {
    16509: "AWS",
    14618: "AWS",
    8987: "AWS",
    8075: "Azure",
    8068: "Azure",
    8069: "Azure",
    15169: "GCP",
    396982: "GCP",
    19527: "GCP",
    14061: "DigitalOcean",
    63949: "Linode",
    20473: "Vultr",
    31898: "Oracle",
    36351: "IBM Cloud",
    24940: "Hetzner",
    213230: "Hetzner",
    16276: "OVHcloud",
    45102: "Alibaba Cloud",
    37963: "Alibaba Cloud",
    132203: "Tencent Cloud",
    45090: "Tencent Cloud",
    51167: "Contabo",
    12876: "Scaleway",
    46606: "Unified Layer",
    398324: "Render",
    16397: "Equinix Metal",
    54825: "Equinix Metal",
}

# ASN organisation names that point to a provider when the number is unknown
ASN_ORG_HINTS: tuple[tuple[str, str], ...] = (
    ("amazon", "AWS"),
    ("microsoft", "Azure"),
    ("google", "GCP"),
    ("cloudflare", "Cloudflare"),
    ("fastly", "Fastly"),
    ("akamai", "Akamai"),
    ("digitalocean", "DigitalOcean"),
    ("oracle", "Oracle"),
    ("hetzner", "Hetzner"),
    ("ovh", "OVHcloud"),
    ("linode", "Linode"),
    ("vultr", "Vultr"),
    ("alibaba", "Alibaba Cloud"),
    ("tencent", "Tencent Cloud"),
    ("ibm", "IBM Cloud"),
    ("scaleway", "Scaleway"),
)


# ---------------------------------------------------------------- cloud assets


class ResourceType(StrEnum):
    CDN = "cdn"
    OBJECT_STORAGE = "object_storage"
    LOAD_BALANCER = "load_balancer"
    SERVERLESS = "serverless"
    PAAS = "paas"
    API_GATEWAY = "api_gateway"
    DNS_TRAFFIC = "traffic_manager"
    COMPUTE = "compute"
    SAAS = "saas"
    OTHER = "other"


RESOURCE_LABELS: dict[str, str] = {
    ResourceType.CDN.value: "CDN edge",
    ResourceType.OBJECT_STORAGE.value: "Object storage",
    ResourceType.LOAD_BALANCER.value: "Load balancer",
    ResourceType.SERVERLESS.value: "Serverless",
    ResourceType.PAAS.value: "Platform app",
    ResourceType.API_GATEWAY.value: "API gateway",
    ResourceType.DNS_TRAFFIC.value: "Traffic manager",
    ResourceType.COMPUTE.value: "Compute",
    ResourceType.SAAS.value: "Hosted service",
    ResourceType.OTHER.value: "Other",
}


@dataclass(frozen=True)
class CloudPattern:
    """A hostname fragment that names a provider's service."""

    fragment: str
    provider: str
    service: str
    resource: str
    shields: bool = False


R = ResourceType

# Order matters: the first fragment found in a name or its CNAME chain wins.
CLOUD_PATTERNS: tuple[CloudPattern, ...] = (
    # AWS
    CloudPattern(".cloudfront.net", "AWS", "CloudFront", R.CDN.value, shields=True),
    CloudPattern(".s3-website", "AWS", "S3 website", R.OBJECT_STORAGE.value),
    CloudPattern(".s3.amazonaws.com", "AWS", "S3", R.OBJECT_STORAGE.value),
    CloudPattern(".s3.dualstack.", "AWS", "S3", R.OBJECT_STORAGE.value),
    CloudPattern("s3.amazonaws.com", "AWS", "S3", R.OBJECT_STORAGE.value),
    CloudPattern(
        ".elb.amazonaws.com", "AWS", "Elastic Load Balancing", R.LOAD_BALANCER.value
    ),
    CloudPattern(".execute-api.", "AWS", "API Gateway", R.API_GATEWAY.value),
    CloudPattern(".lambda-url.", "AWS", "Lambda function URL", R.SERVERLESS.value),
    CloudPattern(".awsapprunner.com", "AWS", "App Runner", R.PAAS.value),
    CloudPattern(".amplifyapp.com", "AWS", "Amplify", R.PAAS.value),
    CloudPattern(".elasticbeanstalk.com", "AWS", "Elastic Beanstalk", R.PAAS.value),
    CloudPattern(
        ".awsglobalaccelerator.com", "AWS", "Global Accelerator", R.LOAD_BALANCER.value
    ),
    CloudPattern(".compute.amazonaws.com", "AWS", "EC2", R.COMPUTE.value),
    CloudPattern(".compute-1.amazonaws.com", "AWS", "EC2", R.COMPUTE.value),
    CloudPattern(".rds.amazonaws.com", "AWS", "RDS", R.COMPUTE.value),
    CloudPattern(".es.amazonaws.com", "AWS", "OpenSearch", R.COMPUTE.value),
    # Azure
    CloudPattern(
        ".blob.core.windows.net", "Azure", "Blob Storage", R.OBJECT_STORAGE.value
    ),
    CloudPattern(
        ".web.core.windows.net", "Azure", "Static website", R.OBJECT_STORAGE.value
    ),
    CloudPattern(".azurefd.net", "Azure", "Front Door", R.CDN.value, shields=True),
    CloudPattern(".azureedge.net", "Azure", "Azure CDN", R.CDN.value, shields=True),
    CloudPattern(
        ".trafficmanager.net", "Azure", "Traffic Manager", R.DNS_TRAFFIC.value
    ),
    CloudPattern(".azurewebsites.net", "Azure", "App Service", R.PAAS.value),
    CloudPattern(".azurestaticapps.net", "Azure", "Static Web Apps", R.PAAS.value),
    CloudPattern(".azurecontainerapps.io", "Azure", "Container Apps", R.PAAS.value),
    CloudPattern(".cloudapp.azure.com", "Azure", "Virtual machine", R.COMPUTE.value),
    CloudPattern(".cloudapp.net", "Azure", "Cloud service", R.COMPUTE.value),
    CloudPattern(".azure-api.net", "Azure", "API Management", R.API_GATEWAY.value),
    CloudPattern(".database.windows.net", "Azure", "SQL Database", R.COMPUTE.value),
    # Google Cloud
    CloudPattern(
        ".storage.googleapis.com", "GCP", "Cloud Storage", R.OBJECT_STORAGE.value
    ),
    CloudPattern(
        "storage.googleapis.com", "GCP", "Cloud Storage", R.OBJECT_STORAGE.value
    ),
    CloudPattern(".appspot.com", "GCP", "App Engine", R.PAAS.value),
    CloudPattern(".run.app", "GCP", "Cloud Run", R.SERVERLESS.value),
    CloudPattern(".cloudfunctions.net", "GCP", "Cloud Functions", R.SERVERLESS.value),
    CloudPattern(".firebaseapp.com", "GCP", "Firebase Hosting", R.PAAS.value),
    CloudPattern(".web.app", "GCP", "Firebase Hosting", R.PAAS.value),
    CloudPattern(".googleusercontent.com", "GCP", "Compute Engine", R.COMPUTE.value),
    CloudPattern("ghs.googlehosted.com", "GCP", "Google-hosted site", R.SAAS.value),
    # Edge networks
    CloudPattern(
        ".cdn.cloudflare.net", "Cloudflare", "Cloudflare CDN", R.CDN.value, shields=True
    ),
    CloudPattern(".pages.dev", "Cloudflare", "Pages", R.PAAS.value, shields=True),
    CloudPattern(
        ".workers.dev", "Cloudflare", "Workers", R.SERVERLESS.value, shields=True
    ),
    CloudPattern(".r2.dev", "Cloudflare", "R2", R.OBJECT_STORAGE.value),
    CloudPattern(".fastly.net", "Fastly", "Fastly CDN", R.CDN.value, shields=True),
    CloudPattern(".fastlylb.net", "Fastly", "Fastly CDN", R.CDN.value, shields=True),
    CloudPattern(".edgekey.net", "Akamai", "Akamai CDN", R.CDN.value, shields=True),
    CloudPattern(".edgesuite.net", "Akamai", "Akamai CDN", R.CDN.value, shields=True),
    CloudPattern(".akamaiedge.net", "Akamai", "Akamai CDN", R.CDN.value, shields=True),
    CloudPattern(".akamaized.net", "Akamai", "Akamai CDN", R.CDN.value, shields=True),
    CloudPattern(".akamaihd.net", "Akamai", "Akamai CDN", R.CDN.value, shields=True),
    CloudPattern(".akamai.net", "Akamai", "Akamai CDN", R.CDN.value, shields=True),
    CloudPattern(".incapdns.net", "Imperva", "Imperva WAF", R.CDN.value, shields=True),
    CloudPattern(".sucuri.net", "Sucuri", "Sucuri WAF", R.CDN.value, shields=True),
    CloudPattern(".b-cdn.net", "Bunny", "Bunny CDN", R.CDN.value, shields=True),
    CloudPattern(".gcdn.co", "Gcore", "Gcore CDN", R.CDN.value, shields=True),
    CloudPattern(".cdn77.org", "CDN77", "CDN77", R.CDN.value, shields=True),
    CloudPattern(".edgecastcdn.net", "Edgio", "Edgio CDN", R.CDN.value, shields=True),
    # Platforms
    CloudPattern(".vercel.app", "Vercel", "Vercel", R.PAAS.value),
    CloudPattern("cname.vercel-dns.com", "Vercel", "Vercel", R.PAAS.value),
    CloudPattern(".netlify.app", "Netlify", "Netlify", R.PAAS.value),
    CloudPattern(".netlify.com", "Netlify", "Netlify", R.PAAS.value),
    CloudPattern(".herokuapp.com", "Heroku", "Heroku", R.PAAS.value),
    CloudPattern(".herokudns.com", "Heroku", "Heroku", R.PAAS.value),
    CloudPattern(".fly.dev", "Fly.io", "Fly.io", R.PAAS.value),
    CloudPattern(".onrender.com", "Render", "Render", R.PAAS.value),
    CloudPattern(".up.railway.app", "Railway", "Railway", R.PAAS.value),
    CloudPattern(".github.io", "GitHub", "GitHub Pages", R.PAAS.value),
    CloudPattern(".gitlab.io", "GitLab", "GitLab Pages", R.PAAS.value),
    CloudPattern(
        ".digitaloceanspaces.com", "DigitalOcean", "Spaces", R.OBJECT_STORAGE.value
    ),
    CloudPattern(".ondigitalocean.app", "DigitalOcean", "App Platform", R.PAAS.value),
    CloudPattern(".objectstorage.", "Oracle", "Object Storage", R.OBJECT_STORAGE.value),
    CloudPattern(".oraclecloud.com", "Oracle", "Oracle Cloud", R.COMPUTE.value),
    CloudPattern(".aliyuncs.com", "Alibaba Cloud", "Alibaba Cloud", R.COMPUTE.value),
    CloudPattern(".myqcloud.com", "Tencent Cloud", "Tencent Cloud", R.COMPUTE.value),
    CloudPattern(
        ".linodeobjects.com", "Linode", "Object Storage", R.OBJECT_STORAGE.value
    ),
    CloudPattern(".wasabisys.com", "Wasabi", "Wasabi", R.OBJECT_STORAGE.value),
    CloudPattern(".backblazeb2.com", "Backblaze", "B2", R.OBJECT_STORAGE.value),
    CloudPattern(".myshopify.com", "Shopify", "Shopify store", R.SAAS.value),
    CloudPattern(".wpengine.com", "WP Engine", "WP Engine", R.PAAS.value),
    CloudPattern(".kinsta.cloud", "Kinsta", "Kinsta", R.PAAS.value),
    CloudPattern(".pantheonsite.io", "Pantheon", "Pantheon", R.PAAS.value),
    CloudPattern(".squarespace.com", "Squarespace", "Squarespace", R.SAAS.value),
    CloudPattern(".wixdns.net", "Wix", "Wix", R.SAAS.value),
    CloudPattern(".webflow.io", "Webflow", "Webflow", R.SAAS.value),
    CloudPattern(".zendesk.com", "Zendesk", "Zendesk", R.SAAS.value),
    CloudPattern(".freshdesk.com", "Freshworks", "Freshdesk", R.SAAS.value),
    CloudPattern(".hubspot.net", "HubSpot", "HubSpot", R.SAAS.value),
    CloudPattern(".hs-sites.com", "HubSpot", "HubSpot", R.SAAS.value),
    CloudPattern(".ghost.io", "Ghost", "Ghost", R.SAAS.value),
    CloudPattern(".readthedocs.io", "Read the Docs", "Read the Docs", R.SAAS.value),
    CloudPattern(".statuspage.io", "Atlassian", "Statuspage", R.SAAS.value),
    CloudPattern(".atlassian.net", "Atlassian", "Atlassian Cloud", R.SAAS.value),
    CloudPattern(".unbouncepages.com", "Unbounce", "Unbounce", R.SAAS.value),
)

# provider names the cdncheck tool reports, normalised to ours
CDNCHECK_NAMES: dict[str, str] = {
    "cloudflare": "Cloudflare",
    "akamai": "Akamai",
    "fastly": "Fastly",
    "cloudfront": "AWS",
    "amazon": "AWS",
    "aws": "AWS",
    "azure": "Azure",
    "google": "GCP",
    "gcp": "GCP",
    "incapsula": "Imperva",
    "imperva": "Imperva",
    "sucuri": "Sucuri",
    "bunnycdn": "Bunny",
    "stackpath": "StackPath",
    "oracle": "Oracle",
    "digitalocean": "DigitalOcean",
}


# ---------------------------------------------------------------- TLS


class TlsGrade(StrEnum):
    A_PLUS = "A+"
    A = "A"
    B = "B"
    C = "C"
    D = "D"
    F = "F"


GRADE_ORDER: tuple[str, ...] = tuple(g.value for g in TlsGrade)


class TlsIssue(StrEnum):
    HANDSHAKE_FAILED = "handshake_failed"
    EXPIRED = "expired"
    EXPIRING_SOON = "expiring_soon"
    NOT_YET_VALID = "not_yet_valid"
    SELF_SIGNED = "self_signed"
    UNTRUSTED = "untrusted"
    NAME_MISMATCH = "name_mismatch"
    REVOKED = "revoked"
    SSL3_ENABLED = "ssl3_enabled"
    TLS10_ENABLED = "tls10_enabled"
    TLS11_ENABLED = "tls11_enabled"
    NO_TLS13 = "no_tls13"
    INSECURE_CIPHER = "insecure_cipher"
    WEAK_CIPHER = "weak_cipher"
    WEAK_SIGNATURE = "weak_signature"
    WILDCARD = "wildcard"


@dataclass(frozen=True)
class TlsIssueSpec:
    key: str
    label: str
    severity: str  # high, medium, low, info
    fix: str


TLS_ISSUES: tuple[TlsIssueSpec, ...] = (
    TlsIssueSpec(
        TlsIssue.HANDSHAKE_FAILED,
        "Handshake failed",
        "medium",
        "Check the listener and the certificate chain.",
    ),
    TlsIssueSpec(
        TlsIssue.EXPIRED, "Certificate expired", "high", "Renew the certificate."
    ),
    TlsIssueSpec(
        TlsIssue.REVOKED,
        "Certificate revoked",
        "high",
        "Issue and deploy a new certificate.",
    ),
    TlsIssueSpec(TlsIssue.SSL3_ENABLED, "SSL 3.0 accepted", "high", "Disable SSL 3.0."),
    TlsIssueSpec(
        TlsIssue.INSECURE_CIPHER,
        "Insecure cipher accepted",
        "high",
        "Remove NULL, EXPORT, RC4 and anonymous suites.",
    ),
    TlsIssueSpec(
        TlsIssue.SELF_SIGNED,
        "Self-signed certificate",
        "medium",
        "Use a certificate from a public authority.",
    ),
    TlsIssueSpec(
        TlsIssue.UNTRUSTED,
        "Untrusted chain",
        "medium",
        "Serve the full intermediate chain.",
    ),
    TlsIssueSpec(
        TlsIssue.NAME_MISMATCH,
        "Name not on certificate",
        "medium",
        "Add the name to the certificate SANs.",
    ),
    TlsIssueSpec(
        TlsIssue.TLS10_ENABLED, "TLS 1.0 accepted", "medium", "Disable TLS 1.0."
    ),
    TlsIssueSpec(
        TlsIssue.TLS11_ENABLED, "TLS 1.1 accepted", "medium", "Disable TLS 1.1."
    ),
    TlsIssueSpec(
        TlsIssue.WEAK_CIPHER,
        "Weak cipher accepted",
        "low",
        "Prefer AEAD suites with forward secrecy.",
    ),
    TlsIssueSpec(
        TlsIssue.WEAK_SIGNATURE,
        "Weak signature algorithm",
        "medium",
        "Reissue with SHA-256 or stronger.",
    ),
    TlsIssueSpec(
        TlsIssue.NOT_YET_VALID,
        "Certificate not yet valid",
        "medium",
        "Check the server clock and the certificate dates.",
    ),
    TlsIssueSpec(
        TlsIssue.EXPIRING_SOON,
        "Expires within 30 days",
        "low",
        "Renew before it lapses.",
    ),
    TlsIssueSpec(TlsIssue.NO_TLS13, "No TLS 1.3", "info", "Enable TLS 1.3."),
    TlsIssueSpec(
        TlsIssue.WILDCARD,
        "Wildcard certificate",
        "info",
        "Scope certificates to the names they serve.",
    ),
)

TLS_ISSUE_BY_KEY: dict[str, TlsIssueSpec] = {str(s.key): s for s in TLS_ISSUES}

TLS_VERSION_LABELS: dict[str, str] = {
    "ssl30": "SSL 3.0",
    "tls10": "TLS 1.0",
    "tls11": "TLS 1.1",
    "tls12": "TLS 1.2",
    "tls13": "TLS 1.3",
}

WEAK_SIGNATURES: tuple[str, ...] = ("md5", "sha1")


# ---------------------------------------------------------------- third parties


class VendorCategory(StrEnum):
    ANALYTICS = "analytics"
    ADVERTISING = "advertising"
    CDN = "cdn"
    CLOUD = "cloud"
    EMAIL = "email"
    PAYMENTS = "payments"
    AUTH = "identity"
    SUPPORT = "support"
    MARKETING = "marketing"
    MONITORING = "monitoring"
    SOCIAL = "social"
    FONTS = "fonts"
    SECURITY = "security"
    COLLABORATION = "collaboration"
    VIDEO = "media"
    MAPS = "maps"
    COMMERCE = "commerce"
    DEVTOOLS = "devtools"
    AI = "ai"


CATEGORY_LABELS: dict[str, str] = {
    VendorCategory.ANALYTICS.value: "Analytics",
    VendorCategory.ADVERTISING.value: "Advertising",
    VendorCategory.CDN.value: "CDN and hosting",
    VendorCategory.CLOUD.value: "Cloud",
    VendorCategory.EMAIL.value: "Email",
    VendorCategory.PAYMENTS.value: "Payments",
    VendorCategory.AUTH.value: "Identity",
    VendorCategory.SUPPORT.value: "Support and chat",
    VendorCategory.MARKETING.value: "Marketing",
    VendorCategory.MONITORING.value: "Monitoring",
    VendorCategory.SOCIAL.value: "Social",
    VendorCategory.FONTS.value: "Fonts and libraries",
    VendorCategory.SECURITY.value: "Security",
    VendorCategory.COLLABORATION.value: "Collaboration",
    VendorCategory.VIDEO.value: "Media",
    VendorCategory.MAPS.value: "Maps",
    VendorCategory.COMMERCE.value: "Commerce",
    VendorCategory.DEVTOOLS.value: "Developer tools",
    VendorCategory.AI.value: "AI services",
}


class VendorRisk(StrEnum):
    """How much of the business a vendor holds when it is compromised."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class VendorSource(StrEnum):
    CSP = "csp"
    SCRIPT = "script"
    LINK = "link"
    MX = "mx"
    SPF = "spf"
    CNAME = "cname"
    HEADER = "header"
    TXT = "txt_verification"
    TENANT = "tenant_probe"


SOURCE_LABELS: dict[str, str] = {
    VendorSource.CSP.value: "Content-Security-Policy",
    VendorSource.SCRIPT.value: "Scripts and assets",
    VendorSource.LINK.value: "Crawled links",
    VendorSource.MX.value: "MX record",
    VendorSource.SPF.value: "SPF include",
    VendorSource.CNAME.value: "CNAME chain",
    VendorSource.HEADER.value: "Response header",
    VendorSource.TXT.value: "Domain verification TXT",
    VendorSource.TENANT.value: "Tenant probe",
}


@dataclass(frozen=True)
class Vendor:
    fragment: str
    name: str
    category: str
    risk: str


C = VendorCategory
K = VendorRisk

VENDORS: tuple[Vendor, ...] = (
    # identity: a compromise here is a compromise of every app behind it
    Vendor("okta.com", "Okta", C.AUTH.value, K.HIGH.value),
    Vendor("oktacdn.com", "Okta", C.AUTH.value, K.HIGH.value),
    Vendor("auth0.com", "Auth0", C.AUTH.value, K.HIGH.value),
    Vendor("onelogin.com", "OneLogin", C.AUTH.value, K.HIGH.value),
    Vendor(
        "login.microsoftonline.com", "Microsoft Entra ID", C.AUTH.value, K.HIGH.value
    ),
    Vendor("accounts.google.com", "Google Sign-In", C.AUTH.value, K.HIGH.value),
    Vendor("pingidentity.com", "Ping Identity", C.AUTH.value, K.HIGH.value),
    Vendor("duosecurity.com", "Duo", C.AUTH.value, K.HIGH.value),
    Vendor("clerk.com", "Clerk", C.AUTH.value, K.HIGH.value),
    Vendor("clerk.accounts.dev", "Clerk", C.AUTH.value, K.HIGH.value),
    Vendor("cognito", "AWS Cognito", C.AUTH.value, K.HIGH.value),
    Vendor("jumpcloud.com", "JumpCloud", C.AUTH.value, K.HIGH.value),
    Vendor("workos.com", "WorkOS", C.AUTH.value, K.HIGH.value),
    # payments
    Vendor("stripe.com", "Stripe", C.PAYMENTS.value, K.HIGH.value),
    Vendor("stripe.network", "Stripe", C.PAYMENTS.value, K.HIGH.value),
    Vendor("paypal.com", "PayPal", C.PAYMENTS.value, K.HIGH.value),
    Vendor("paypalobjects.com", "PayPal", C.PAYMENTS.value, K.HIGH.value),
    Vendor("braintreegateway.com", "Braintree", C.PAYMENTS.value, K.HIGH.value),
    Vendor("adyen.com", "Adyen", C.PAYMENTS.value, K.HIGH.value),
    Vendor("razorpay.com", "Razorpay", C.PAYMENTS.value, K.HIGH.value),
    Vendor("checkout.com", "Checkout.com", C.PAYMENTS.value, K.HIGH.value),
    Vendor("squareup.com", "Square", C.PAYMENTS.value, K.HIGH.value),
    Vendor("klarna.com", "Klarna", C.PAYMENTS.value, K.HIGH.value),
    Vendor("paytm.com", "Paytm", C.PAYMENTS.value, K.HIGH.value),
    Vendor("cashfree.com", "Cashfree", C.PAYMENTS.value, K.HIGH.value),
    Vendor("payu.in", "PayU", C.PAYMENTS.value, K.HIGH.value),
    Vendor("recurly.com", "Recurly", C.PAYMENTS.value, K.HIGH.value),
    Vendor("chargebee.com", "Chargebee", C.PAYMENTS.value, K.HIGH.value),
    Vendor("paddle.com", "Paddle", C.PAYMENTS.value, K.HIGH.value),
    # email delivery and hosted mail
    Vendor("aspmx.l.google.com", "Google Workspace", C.EMAIL.value, K.HIGH.value),
    Vendor("smtp.google.com", "Google Workspace", C.EMAIL.value, K.HIGH.value),
    Vendor("googlemail.com", "Google Workspace", C.EMAIL.value, K.HIGH.value),
    Vendor("_spf.google.com", "Google Workspace", C.EMAIL.value, K.HIGH.value),
    Vendor("outlook.com", "Microsoft 365", C.EMAIL.value, K.HIGH.value),
    Vendor("protection.outlook.com", "Microsoft 365", C.EMAIL.value, K.HIGH.value),
    Vendor("zoho.com", "Zoho Mail", C.EMAIL.value, K.HIGH.value),
    Vendor("zoho.in", "Zoho Mail", C.EMAIL.value, K.HIGH.value),
    Vendor("protonmail.ch", "Proton Mail", C.EMAIL.value, K.HIGH.value),
    Vendor("mimecast.com", "Mimecast", C.EMAIL.value, K.HIGH.value),
    Vendor("pphosted.com", "Proofpoint", C.EMAIL.value, K.HIGH.value),
    Vendor("ppe-hosted.com", "Proofpoint Essentials", C.EMAIL.value, K.HIGH.value),
    Vendor("barracudanetworks.com", "Barracuda", C.EMAIL.value, K.HIGH.value),
    Vendor("messagelabs.com", "Broadcom Email Security", C.EMAIL.value, K.HIGH.value),
    Vendor("sendgrid.net", "SendGrid", C.EMAIL.value, K.MEDIUM.value),
    Vendor("mailgun.org", "Mailgun", C.EMAIL.value, K.MEDIUM.value),
    Vendor("amazonses.com", "Amazon SES", C.EMAIL.value, K.MEDIUM.value),
    Vendor("mandrillapp.com", "Mailchimp Transactional", C.EMAIL.value, K.MEDIUM.value),
    Vendor("mailchimp", "Mailchimp", C.EMAIL.value, K.MEDIUM.value),
    Vendor("mcsv.net", "Mailchimp", C.EMAIL.value, K.MEDIUM.value),
    Vendor("sparkpostmail.com", "SparkPost", C.EMAIL.value, K.MEDIUM.value),
    Vendor("postmarkapp.com", "Postmark", C.EMAIL.value, K.MEDIUM.value),
    Vendor("mtasv.net", "Postmark", C.EMAIL.value, K.MEDIUM.value),
    Vendor("sendinblue.com", "Brevo", C.EMAIL.value, K.MEDIUM.value),
    Vendor("brevo.com", "Brevo", C.EMAIL.value, K.MEDIUM.value),
    Vendor("mailjet.com", "Mailjet", C.EMAIL.value, K.MEDIUM.value),
    Vendor("zendesk.com", "Zendesk", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("salesforce.com", "Salesforce", C.MARKETING.value, K.HIGH.value),
    Vendor(
        "exacttarget.com",
        "Salesforce Marketing Cloud",
        C.MARKETING.value,
        K.MEDIUM.value,
    ),
    Vendor("hubspot", "HubSpot", C.MARKETING.value, K.MEDIUM.value),
    Vendor("hs-scripts.com", "HubSpot", C.MARKETING.value, K.MEDIUM.value),
    Vendor("hsforms", "HubSpot", C.MARKETING.value, K.MEDIUM.value),
    Vendor("marketo", "Marketo", C.MARKETING.value, K.MEDIUM.value),
    Vendor("mktoresp.com", "Marketo", C.MARKETING.value, K.MEDIUM.value),
    Vendor("pardot.com", "Pardot", C.MARKETING.value, K.MEDIUM.value),
    Vendor("klaviyo.com", "Klaviyo", C.MARKETING.value, K.MEDIUM.value),
    Vendor("braze.com", "Braze", C.MARKETING.value, K.MEDIUM.value),
    Vendor("customer.io", "Customer.io", C.MARKETING.value, K.MEDIUM.value),
    Vendor("iterable.com", "Iterable", C.MARKETING.value, K.MEDIUM.value),
    Vendor("onesignal.com", "OneSignal", C.MARKETING.value, K.MEDIUM.value),
    Vendor("optimizely.com", "Optimizely", C.MARKETING.value, K.MEDIUM.value),
    Vendor("vwo.com", "VWO", C.MARKETING.value, K.MEDIUM.value),
    Vendor("unbounce.com", "Unbounce", C.MARKETING.value, K.LOW.value),
    Vendor("typeform.com", "Typeform", C.MARKETING.value, K.MEDIUM.value),
    Vendor("jotform.com", "Jotform", C.MARKETING.value, K.MEDIUM.value),
    Vendor("surveymonkey.com", "SurveyMonkey", C.MARKETING.value, K.LOW.value),
    # analytics: these run script in every page they load on
    Vendor(
        "google-analytics.com", "Google Analytics", C.ANALYTICS.value, K.MEDIUM.value
    ),
    Vendor(
        "analytics.google.com", "Google Analytics", C.ANALYTICS.value, K.MEDIUM.value
    ),
    Vendor(
        "googletagmanager.com", "Google Tag Manager", C.ANALYTICS.value, K.MEDIUM.value
    ),
    Vendor("segment.com", "Segment", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("segment.io", "Segment", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("mixpanel.com", "Mixpanel", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("amplitude.com", "Amplitude", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("heap.io", "Heap", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("heapanalytics.com", "Heap", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("hotjar.com", "Hotjar", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("hotjar.io", "Hotjar", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("fullstory.com", "FullStory", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("clarity.ms", "Microsoft Clarity", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("posthog.com", "PostHog", C.ANALYTICS.value, K.MEDIUM.value),
    Vendor("plausible.io", "Plausible", C.ANALYTICS.value, K.LOW.value),
    Vendor("matomo", "Matomo", C.ANALYTICS.value, K.LOW.value),
    Vendor("newrelic.com", "New Relic", C.MONITORING.value, K.MEDIUM.value),
    Vendor("nr-data.net", "New Relic", C.MONITORING.value, K.MEDIUM.value),
    Vendor("datadoghq.com", "Datadog", C.MONITORING.value, K.MEDIUM.value),
    Vendor(
        "datadoghq-browser-agent.com", "Datadog", C.MONITORING.value, K.MEDIUM.value
    ),
    Vendor("sentry.io", "Sentry", C.MONITORING.value, K.MEDIUM.value),
    Vendor("sentry-cdn.com", "Sentry", C.MONITORING.value, K.MEDIUM.value),
    Vendor("bugsnag.com", "Bugsnag", C.MONITORING.value, K.MEDIUM.value),
    Vendor("rollbar.com", "Rollbar", C.MONITORING.value, K.MEDIUM.value),
    Vendor("logrocket", "LogRocket", C.MONITORING.value, K.MEDIUM.value),
    Vendor("dynatrace.com", "Dynatrace", C.MONITORING.value, K.MEDIUM.value),
    Vendor("elastic-cloud.com", "Elastic Cloud", C.MONITORING.value, K.MEDIUM.value),
    Vendor("statuspage.io", "Statuspage", C.MONITORING.value, K.LOW.value),
    Vendor("pingdom", "Pingdom", C.MONITORING.value, K.LOW.value),
    # advertising
    Vendor("doubleclick.net", "Google Ads", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor(
        "googlesyndication.com", "Google AdSense", C.ADVERTISING.value, K.MEDIUM.value
    ),
    Vendor("googleadservices.com", "Google Ads", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor("adnxs.com", "Xandr", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor("criteo", "Criteo", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor("taboola.com", "Taboola", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor("outbrain.com", "Outbrain", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor("ads-twitter.com", "X Ads", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor("ads.linkedin.com", "LinkedIn Ads", C.ADVERTISING.value, K.MEDIUM.value),
    Vendor(
        "bat.bing.com", "Microsoft Advertising", C.ADVERTISING.value, K.MEDIUM.value
    ),
    Vendor("quantserve.com", "Quantcast", C.ADVERTISING.value, K.MEDIUM.value),
    # social
    Vendor("facebook.net", "Meta Pixel", C.SOCIAL.value, K.MEDIUM.value),
    Vendor("connect.facebook", "Meta SDK", C.SOCIAL.value, K.MEDIUM.value),
    Vendor("platform.twitter.com", "X widgets", C.SOCIAL.value, K.LOW.value),
    Vendor("platform.linkedin.com", "LinkedIn widgets", C.SOCIAL.value, K.LOW.value),
    Vendor("snap.licdn.com", "LinkedIn Insight", C.SOCIAL.value, K.MEDIUM.value),
    Vendor("tiktok.com", "TikTok Pixel", C.SOCIAL.value, K.MEDIUM.value),
    Vendor("addthis.com", "AddThis", C.SOCIAL.value, K.LOW.value),
    Vendor("sharethis.com", "ShareThis", C.SOCIAL.value, K.LOW.value),
    Vendor("disqus.com", "Disqus", C.SOCIAL.value, K.LOW.value),
    # support and chat widgets
    Vendor("intercom.io", "Intercom", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("intercomcdn.com", "Intercom", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("zdassets.com", "Zendesk", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("freshdesk.com", "Freshdesk", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("freshchat.com", "Freshchat", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("drift.com", "Drift", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("crisp.chat", "Crisp", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("tawk.to", "tawk.to", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("livechatinc.com", "LiveChat", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("olark.com", "Olark", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("helpscout.net", "Help Scout", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("gorgias", "Gorgias", C.SUPPORT.value, K.MEDIUM.value),
    Vendor("uservoice.com", "UserVoice", C.SUPPORT.value, K.LOW.value),
    # collaboration and work tools
    Vendor("slack.com", "Slack", C.COLLABORATION.value, K.HIGH.value),
    Vendor("atlassian.net", "Atlassian Cloud", C.COLLABORATION.value, K.HIGH.value),
    Vendor("atlassian.com", "Atlassian", C.COLLABORATION.value, K.HIGH.value),
    Vendor("notion.so", "Notion", C.COLLABORATION.value, K.HIGH.value),
    Vendor("notion.site", "Notion", C.COLLABORATION.value, K.HIGH.value),
    Vendor("sharepoint.com", "SharePoint", C.COLLABORATION.value, K.HIGH.value),
    Vendor("office.com", "Microsoft 365", C.COLLABORATION.value, K.HIGH.value),
    Vendor("monday.com", "monday.com", C.COLLABORATION.value, K.MEDIUM.value),
    Vendor("asana.com", "Asana", C.COLLABORATION.value, K.MEDIUM.value),
    Vendor("trello.com", "Trello", C.COLLABORATION.value, K.MEDIUM.value),
    Vendor("zoom.us", "Zoom", C.COLLABORATION.value, K.MEDIUM.value),
    Vendor("webex.com", "Webex", C.COLLABORATION.value, K.MEDIUM.value),
    Vendor("box.com", "Box", C.COLLABORATION.value, K.HIGH.value),
    Vendor("dropbox.com", "Dropbox", C.COLLABORATION.value, K.HIGH.value),
    Vendor("docusign.net", "DocuSign", C.COLLABORATION.value, K.HIGH.value),
    Vendor("calendly.com", "Calendly", C.COLLABORATION.value, K.LOW.value),
    # developer tools and code hosting
    Vendor("github.com", "GitHub", C.DEVTOOLS.value, K.HIGH.value),
    Vendor("githubusercontent.com", "GitHub", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("gitlab.com", "GitLab", C.DEVTOOLS.value, K.HIGH.value),
    Vendor("bitbucket.org", "Bitbucket", C.DEVTOOLS.value, K.HIGH.value),
    Vendor("npmjs", "npm", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("algolia.net", "Algolia", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("algolianet.com", "Algolia", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("launchdarkly.com", "LaunchDarkly", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("contentful.com", "Contentful", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("ctfassets.net", "Contentful", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("sanity.io", "Sanity", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("prismic.io", "Prismic", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor(
        "firebaseio.com", "Firebase Realtime Database", C.DEVTOOLS.value, K.HIGH.value
    ),
    Vendor("supabase.co", "Supabase", C.DEVTOOLS.value, K.HIGH.value),
    Vendor("pusher.com", "Pusher", C.DEVTOOLS.value, K.MEDIUM.value),
    Vendor("twilio.com", "Twilio", C.DEVTOOLS.value, K.MEDIUM.value),
    # fonts and shared libraries: a takeover here runs on every page
    Vendor("fonts.googleapis.com", "Google Fonts", C.FONTS.value, K.LOW.value),
    Vendor("fonts.gstatic.com", "Google Fonts", C.FONTS.value, K.LOW.value),
    Vendor("use.typekit.net", "Adobe Fonts", C.FONTS.value, K.LOW.value),
    Vendor("fontawesome", "Font Awesome", C.FONTS.value, K.LOW.value),
    Vendor("cdnjs.cloudflare.com", "cdnjs", C.FONTS.value, K.MEDIUM.value),
    Vendor("cdn.jsdelivr.net", "jsDelivr", C.FONTS.value, K.MEDIUM.value),
    Vendor("unpkg.com", "unpkg", C.FONTS.value, K.MEDIUM.value),
    Vendor(
        "ajax.googleapis.com", "Google Hosted Libraries", C.FONTS.value, K.MEDIUM.value
    ),
    Vendor("code.jquery.com", "jQuery CDN", C.FONTS.value, K.MEDIUM.value),
    Vendor("bootstrapcdn.com", "BootstrapCDN", C.FONTS.value, K.MEDIUM.value),
    Vendor("polyfill.io", "polyfill.io", C.FONTS.value, K.HIGH.value),
    # security vendors
    Vendor("recaptcha", "reCAPTCHA", C.SECURITY.value, K.LOW.value),
    Vendor("hcaptcha.com", "hCaptcha", C.SECURITY.value, K.LOW.value),
    Vendor(
        "challenges.cloudflare.com",
        "Cloudflare Turnstile",
        C.SECURITY.value,
        K.LOW.value,
    ),
    Vendor("onetrust.com", "OneTrust", C.SECURITY.value, K.MEDIUM.value),
    Vendor("cookielaw.org", "OneTrust", C.SECURITY.value, K.MEDIUM.value),
    Vendor("cookiebot.com", "Cookiebot", C.SECURITY.value, K.MEDIUM.value),
    Vendor("trustarc.com", "TrustArc", C.SECURITY.value, K.MEDIUM.value),
    Vendor("perimeterx", "HUMAN", C.SECURITY.value, K.MEDIUM.value),
    Vendor("px-cdn.net", "HUMAN", C.SECURITY.value, K.MEDIUM.value),
    Vendor("datadome.co", "DataDome", C.SECURITY.value, K.MEDIUM.value),
    Vendor("imperva.com", "Imperva", C.SECURITY.value, K.MEDIUM.value),
    Vendor("incapdns.net", "Imperva", C.SECURITY.value, K.MEDIUM.value),
    Vendor("sucuri.net", "Sucuri", C.SECURITY.value, K.MEDIUM.value),
    # CDN and hosting
    Vendor("cloudflare", "Cloudflare", C.CDN.value, K.MEDIUM.value),
    Vendor("cloudfront.net", "AWS CloudFront", C.CDN.value, K.MEDIUM.value),
    Vendor("akamai", "Akamai", C.CDN.value, K.MEDIUM.value),
    Vendor("edgekey.net", "Akamai", C.CDN.value, K.MEDIUM.value),
    Vendor("edgesuite.net", "Akamai", C.CDN.value, K.MEDIUM.value),
    Vendor("fastly", "Fastly", C.CDN.value, K.MEDIUM.value),
    Vendor("azureedge.net", "Azure CDN", C.CDN.value, K.MEDIUM.value),
    Vendor("azurefd.net", "Azure Front Door", C.CDN.value, K.MEDIUM.value),
    Vendor("b-cdn.net", "Bunny CDN", C.CDN.value, K.MEDIUM.value),
    Vendor("vercel", "Vercel", C.CDN.value, K.MEDIUM.value),
    Vendor("netlify", "Netlify", C.CDN.value, K.MEDIUM.value),
    Vendor("herokuapp.com", "Heroku", C.CLOUD.value, K.MEDIUM.value),
    Vendor("amazonaws.com", "AWS", C.CLOUD.value, K.MEDIUM.value),
    Vendor("windows.net", "Azure", C.CLOUD.value, K.MEDIUM.value),
    Vendor("azurewebsites.net", "Azure App Service", C.CLOUD.value, K.MEDIUM.value),
    Vendor("googleapis.com", "Google Cloud", C.CLOUD.value, K.MEDIUM.value),
    Vendor("appspot.com", "Google App Engine", C.CLOUD.value, K.MEDIUM.value),
    Vendor(
        "digitaloceanspaces.com", "DigitalOcean Spaces", C.CLOUD.value, K.MEDIUM.value
    ),
    # media, maps, commerce
    Vendor("youtube.com", "YouTube", C.VIDEO.value, K.LOW.value),
    Vendor("ytimg.com", "YouTube", C.VIDEO.value, K.LOW.value),
    Vendor("vimeo.com", "Vimeo", C.VIDEO.value, K.LOW.value),
    Vendor("vimeocdn.com", "Vimeo", C.VIDEO.value, K.LOW.value),
    Vendor("wistia", "Wistia", C.VIDEO.value, K.LOW.value),
    Vendor("cloudinary.com", "Cloudinary", C.VIDEO.value, K.LOW.value),
    Vendor("imgix.net", "imgix", C.VIDEO.value, K.LOW.value),
    Vendor("maps.googleapis.com", "Google Maps", C.MAPS.value, K.LOW.value),
    Vendor("mapbox.com", "Mapbox", C.MAPS.value, K.LOW.value),
    Vendor("shopify.com", "Shopify", C.COMMERCE.value, K.HIGH.value),
    Vendor("myshopify.com", "Shopify", C.COMMERCE.value, K.HIGH.value),
    Vendor("bigcommerce.com", "BigCommerce", C.COMMERCE.value, K.HIGH.value),
    Vendor("wixstatic.com", "Wix", C.COMMERCE.value, K.MEDIUM.value),
    Vendor("squarespace", "Squarespace", C.COMMERCE.value, K.MEDIUM.value),
    Vendor("webflow", "Webflow", C.COMMERCE.value, K.MEDIUM.value),
    Vendor("wpengine.com", "WP Engine", C.COMMERCE.value, K.MEDIUM.value),
    # AI services wired into front ends
    Vendor("api.openai.com", "OpenAI", C.AI.value, K.HIGH.value),
    Vendor("api.anthropic.com", "Anthropic", C.AI.value, K.HIGH.value),
    Vendor(
        "generativelanguage.googleapis.com", "Google Gemini", C.AI.value, K.HIGH.value
    ),
    Vendor("openai.azure.com", "Azure OpenAI", C.AI.value, K.HIGH.value),
)

# TXT records a SaaS asks a domain owner to publish to prove ownership
VERIFICATION_TXT: tuple[tuple[str, str, str], ...] = (
    ("google-site-verification=", "Google Search Console", C.MARKETING.value),
    ("ms=ms", "Microsoft 365", C.COLLABORATION.value),
    ("facebook-domain-verification=", "Meta Business", C.SOCIAL.value),
    ("atlassian-domain-verification=", "Atlassian Cloud", C.COLLABORATION.value),
    ("apple-domain-verification=", "Apple", C.DEVTOOLS.value),
    ("docusign=", "DocuSign", C.COLLABORATION.value),
    ("adobe-idp-site-verification=", "Adobe", C.AUTH.value),
    ("zoom-domain-verification", "Zoom", C.COLLABORATION.value),
    ("stripe-verification=", "Stripe", C.PAYMENTS.value),
    ("hubspot-developer-verification=", "HubSpot", C.MARKETING.value),
    ("slack-domain-verification=", "Slack", C.COLLABORATION.value),
    ("dropbox-domain-verification=", "Dropbox", C.COLLABORATION.value),
    ("onetrust-domain-verification=", "OneTrust", C.SECURITY.value),
    ("miro-verification=", "Miro", C.COLLABORATION.value),
    ("notion-domain-verification", "Notion", C.COLLABORATION.value),
    ("openai-domain-verification=", "OpenAI", C.AI.value),
    ("cisco-ci-domain-verification=", "Webex", C.COLLABORATION.value),
    ("zoho-verification=", "Zoho", C.EMAIL.value),
    ("github-verification", "GitHub", C.DEVTOOLS.value),
    ("_github-challenge", "GitHub", C.DEVTOOLS.value),
    ("okta-verification", "Okta", C.AUTH.value),
    ("brevo-code:", "Brevo", C.EMAIL.value),
    ("mailru-verification", "Mail.ru", C.EMAIL.value),
    ("yandex-verification", "Yandex", C.MARKETING.value),
    ("globalsign-domain-verification=", "GlobalSign", C.SECURITY.value),
    ("_globalsign-domain-verification=", "GlobalSign", C.SECURITY.value),
    ("knowbe4-site-verification=", "KnowBe4", C.SECURITY.value),
    ("amazonses:", "Amazon SES", C.EMAIL.value),
)

VERIFICATION_RISK: dict[str, str] = {
    C.AUTH.value: K.HIGH.value,
    C.PAYMENTS.value: K.HIGH.value,
    C.COLLABORATION.value: K.MEDIUM.value,
    C.EMAIL.value: K.MEDIUM.value,
}

# SaaS products that give each customer a named tenant at a predictable host.
# {slug} is the target's registrable label, e.g. "acme" for acme.com.
SAAS_TENANTS: tuple[tuple[str, str, str], ...] = (
    ("https://{slug}.slack.com", "Slack", C.COLLABORATION.value),
    ("https://{slug}.atlassian.net", "Atlassian Cloud", C.COLLABORATION.value),
    ("https://{slug}.zendesk.com", "Zendesk", C.SUPPORT.value),
    ("https://{slug}.my.salesforce.com", "Salesforce", C.MARKETING.value),
    ("https://{slug}.freshdesk.com", "Freshdesk", C.SUPPORT.value),
    ("https://{slug}.okta.com", "Okta", C.AUTH.value),
    ("https://{slug}.onelogin.com", "OneLogin", C.AUTH.value),
    ("https://{slug}.auth0.com", "Auth0", C.AUTH.value),
    ("https://{slug}.sharepoint.com", "SharePoint", C.COLLABORATION.value),
    ("https://{slug}.service-now.com", "ServiceNow", C.SUPPORT.value),
    ("https://{slug}.monday.com", "monday.com", C.COLLABORATION.value),
    ("https://{slug}.notion.site", "Notion", C.COLLABORATION.value),
    ("https://{slug}.github.io", "GitHub Pages", C.DEVTOOLS.value),
    ("https://{slug}.gitlab.io", "GitLab Pages", C.DEVTOOLS.value),
    ("https://{slug}.workable.com", "Workable", C.COLLABORATION.value),
    ("https://{slug}.bamboohr.com", "BambooHR", C.COLLABORATION.value),
    ("https://{slug}.myworkdayjobs.com", "Workday", C.COLLABORATION.value),
    ("https://{slug}.zoom.us", "Zoom", C.COLLABORATION.value),
    ("https://{slug}.webex.com", "Webex", C.COLLABORATION.value),
    ("https://{slug}.statuspage.io", "Statuspage", C.MONITORING.value),
)

TENANT_PROBE_TIMEOUT = 8
TENANT_ABSENT_CODES: frozenset[int] = frozenset({0, 400, 404, 410})
