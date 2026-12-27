<script lang="ts">
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { untrack } from 'svelte';
	import SparklesIcon from '@lucide/svelte/icons/sparkles';
	import NetworkIcon from '@lucide/svelte/icons/network';
	import LockIcon from '@lucide/svelte/icons/lock';
	import MailIcon from '@lucide/svelte/icons/mail';
	import CloudIcon from '@lucide/svelte/icons/cloud';
	import BlocksIcon from '@lucide/svelte/icons/blocks';
	import * as Tabs from '$lib/components/ui/tabs/index.js';
	import PageHeader from '$lib/components/page-header.svelte';
	import SectionTabs from '$lib/components/section-tabs.svelte';
	import ScopeBar from '$lib/components/dashboard/scope-bar.svelte';
	import IntelOverview from '$lib/components/intel/intel-overview.svelte';
	import DnsPanel from '$lib/components/intel/dns-panel.svelte';
	import TlsPanel from '$lib/components/intel/tls-panel.svelte';
	import EmailPanel from '$lib/components/intel/email-panel.svelte';
	import CloudPanel from '$lib/components/intel/cloud-panel.svelte';
	import ThirdPartyPanel from '$lib/components/intel/third-party-panel.svelte';
	import { projectsStore } from '$lib/stores/projects.svelte';
	import { ROUTES, routeLabels } from '$lib/config/routes';
	import { INTEL_TABS, INTEL_TAB_LABELS, type IntelTab } from '$lib/config/intel';
	import type { IconComponent } from '$lib/config/icons';
	import type { IntelScope } from '$lib/api/intel';
	import { pageTitle } from '$lib/utilities/page-title';
	import { scopeFromParams, scopeToParams } from '$lib/utilities/dashboard-scope';
	import { isScoped, type TargetScope } from '$lib/utilities/surface-scope';

	const ICONS: Record<IntelTab, IconComponent> = {
		overview: SparklesIcon,
		dns: NetworkIcon,
		tls: LockIcon,
		email: MailIcon,
		cloud: CloudIcon,
		'third-party': BlocksIcon
	};
	const DESCRIPTIONS: Record<IntelTab, string> = {
		overview: 'DNS, TLS, email, cloud and third-party exposure of every target',
		dns: 'CNAME chains, reverse names, hosting tiers and dangling records',
		tls: 'Protocol versions, cipher suites and certificates, graded A+ to F',
		email: 'SPF, DMARC, DKIM, MTA-STS, TLS-RPT, BIMI and DANE per mail domain',
		cloud: 'Providers, services and edge shields behind each host',
		'third-party': 'Vendors and SaaS tenants the targets depend on'
	};
	const TABS = INTEL_TABS.map((tab) => ({
		value: tab,
		label: INTEL_TAB_LABELS[tab],
		icon: ICONS[tab]
	}));
	const VALID = new Set<string>(INTEL_TABS);

	let active = $derived<IntelTab>(
		VALID.has(page.params.tab ?? '') ? (page.params.tab as IntelTab) : 'overview'
	);
	let projectId = $derived(projectsStore.activeProject?.id ?? '');
	let target = $derived(scopeFromParams(page.url.searchParams));
	let scanId = $derived(page.url.searchParams.get('scan') ?? undefined);
	let scope = $derived<IntelScope>({ projectId, scanId, ...target });

	function open(tab: IntelTab) {
		void goto(ROUTES.intelligence(tab, page.url.searchParams), { noScroll: true, keepFocus: true });
	}

	function setScope(next: TargetScope) {
		const params = scopeToParams(page.url.searchParams, next);
		void goto(ROUTES.intelligence(active, params), { keepFocus: true, noScroll: true });
	}

	let lastProject = '';
	$effect(() => {
		const pid = projectId;
		untrack(() => {
			if (lastProject && pid && lastProject !== pid && isScoped(target)) setScope({});
			if (pid) lastProject = pid;
		});
	});
</script>

<svelte:head
	><title>{pageTitle(`${INTEL_TAB_LABELS[active]} · ${routeLabels.intelligence}`)}</title
	></svelte:head
>

<div class="flex flex-col gap-6">
	<PageHeader title={routeLabels.intelligence} description={DESCRIPTIONS[active]} />

	<Tabs.Root
		class="gap-6"
		value={active}
		onValueChange={(v) => {
			if (v && v !== active) open(v as IntelTab);
		}}
	>
		<SectionTabs tabs={TABS} />

		{#if projectsStore.activeProject}
			<ScopeBar
				projectSlug={projectsStore.activeProject.slug}
				scope={target}
				known={[]}
				onChange={setScope}
			/>
		{/if}

		{#if projectId}
			{#key active}
				<Tabs.Content value={active} class="space-y-4">
					{#if active === 'overview'}
						<IntelOverview {scope} onOpen={open} />
					{:else if active === 'dns'}
						<DnsPanel {scope} />
					{:else if active === 'tls'}
						<TlsPanel {scope} />
					{:else if active === 'email'}
						<EmailPanel {scope} />
					{:else if active === 'cloud'}
						<CloudPanel {scope} />
					{:else}
						<ThirdPartyPanel {scope} />
					{/if}
				</Tabs.Content>
			{/key}
		{/if}
	</Tabs.Root>
</div>
