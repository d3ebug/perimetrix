import { api } from './client';
import { scopeQuery, type TargetScope } from '$lib/utilities/surface-scope';
import type {
	CloudSummary,
	DnsIntelSummary,
	IntelOverview,
	ThirdPartySummary,
	TlsSummary
} from '$lib/types/intel';

export interface IntelScope extends TargetScope {
	projectId: string;
	scanId?: string;
}

const get = <T>(path: string, scope: IntelScope) =>
	api.get<T>(`/intel/${path}?${scopeQuery({ ...scope })}`);

export const intelApi = {
	overview: (scope: IntelScope) => get<IntelOverview>('overview', scope),
	dns: (scope: IntelScope) => get<DnsIntelSummary>('dns', scope),
	tls: (scope: IntelScope) => get<TlsSummary>('tls', scope),
	cloud: (scope: IntelScope) => get<CloudSummary>('cloud', scope),
	thirdParty: (scope: IntelScope) => get<ThirdPartySummary>('third-party', scope)
};
