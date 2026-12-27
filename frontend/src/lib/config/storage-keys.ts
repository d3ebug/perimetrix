export const STORAGE_KEYS = {
	activeProjectSlug: 'activeProjectSlug',
	askIntelligent: 'perimetrix:ask:intelligent',
	toolboxLastTool: 'perimetrix:toolbox:lastTool',
	proxyLastTool: 'perimetrix:proxy:lastTool',
	proxyConfirm: 'perimetrix:proxy:confirm',
	targetViews: 'targets:views',
	targetsHidden: 'perimetrix:targets:hidden',
	targetsDensity: 'perimetrix:targets:density',
	engineLensTargetType: 'perimetrix:engine:lensTargetType',
	engineSidePane: 'perimetrix:engine:sidePane',
	engineSplit: 'perimetrix:engine:split',
	engineSideTab: 'perimetrix:engine:sideTab',
	contextSplit: 'perimetrix:context:split',
	activityPinned: 'perimetrix:activity:pinned',
	activitySeen: 'perimetrix:activity:seen',
	webAssetsColumns: 'perimetrix:webassets:columns',
	webAssetsDensity: 'perimetrix:webassets:density',
	webAssetsPageSize: 'perimetrix:webassets:pageSize',
	webAssetsRecentQueries: 'perimetrix:webassets:recentQueries',
	webAssetsTimelineWindow: 'perimetrix:webassets:timelineWindow',
	servicesTimelineWindow: 'perimetrix:services:timelineWindow',
	vulnsTimelineWindow: 'perimetrix:vulns:timelineWindow',
	ipsColumns: 'perimetrix:ips:columns',
	ipsRecentQueries: 'perimetrix:ips:recentQueries',
	ipsDensity: 'perimetrix:ips:density',
	ipsPageSize: 'perimetrix:ips:pageSize',
	servicesColumns: 'perimetrix:services:columns',
	servicesRecentQueries: 'perimetrix:services:recentQueries',
	servicesDensity: 'perimetrix:services:density',
	servicesPageSize: 'perimetrix:services:pageSize',
	softwareColumns: 'perimetrix:software:columns',
	softwareRecentQueries: 'perimetrix:software:recentQueries',
	softwareDensity: 'perimetrix:software:density',
	softwarePageSize: 'perimetrix:software:pageSize',
	secretRecentQueries: 'perimetrix:secrets:recentQueries',
	secretPageSize: 'perimetrix:secrets:pageSize',
	endpointsColumns: 'perimetrix:endpoints:columns',
	endpointsRecentQueries: 'perimetrix:endpoints:recentQueries',
	endpointsDensity: 'perimetrix:endpoints:density',
	endpointsPageSize: 'perimetrix:endpoints:pageSize',
	endpointsView: 'perimetrix:endpoints:view',
	endpointsHideRootOnly: 'perimetrix:endpoints:hideRootOnly',
	endpointsHideStatic: 'perimetrix:endpoints:hideStatic',
	endpointsOutlineColumns: 'perimetrix:endpoints:outlineColumns',
	endpointsHostColumns: 'perimetrix:endpoints:hostColumns',
	endpointsExpanded: 'perimetrix:endpoints:expanded',
	vulnsRecentQueries: 'perimetrix:vulns:recentQueries',
	vulnsDensity: 'perimetrix:vulns:density',
	vulnsPageSize: 'perimetrix:vulns:pageSize',
	vulnsView: 'perimetrix:vulns:view',
	vulnsHidden: 'perimetrix:vulns:hidden',
	launchLastPlan: 'perimetrix:launch:lastPlan',
	bountyConnectDismissed: 'perimetrix:bountyhub:connectDismissed',
	dashboardWidgets: 'perimetrix:dashboard:widgets',
	sidebarHidden: 'perimetrix:sidebar:hidden',
	scanTabs: 'perimetrix:scan:tabs',
	paletteRecents: 'perimetrix:palette:recents',
	scansShowMedium: 'perimetrix:scans:showMedium',
	scansColumns: 'perimetrix:scans:columns',
	scansDensity: 'perimetrix:scans:density',
	sessionExpired: 'perimetrix:session:expired',
	previousPage: 'previous-page'
} as const;

const PREFIX = 'perimetrix:';
const LEGACY_PREFIX = 'rengine:';

/** Moves values saved under the reNgine prefix to their PERIMETRIX keys, once per key. */
export function migrateLegacyKeys(store: Storage): void {
	for (const key of Object.values(STORAGE_KEYS)) {
		if (!key.startsWith(PREFIX)) continue;
		const legacy = LEGACY_PREFIX + key.slice(PREFIX.length);
		const value = store.getItem(legacy);
		if (value === null) continue;
		if (store.getItem(key) === null) store.setItem(key, value);
		store.removeItem(legacy);
	}
}

for (const area of ['localStorage', 'sessionStorage'] as const) {
	try {
		if (typeof globalThis[area] !== 'undefined') migrateLegacyKeys(globalThis[area]);
	} catch {
		// storage can be blocked by the browser; the defaults apply then
	}
}
