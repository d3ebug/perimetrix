<script lang="ts">
	import NetworkIcon from '@lucide/svelte/icons/network';
	import LockIcon from '@lucide/svelte/icons/lock';
	import MailIcon from '@lucide/svelte/icons/mail';
	import CloudIcon from '@lucide/svelte/icons/cloud';
	import BlocksIcon from '@lucide/svelte/icons/blocks';
	import ArrowRightIcon from '@lucide/svelte/icons/arrow-right';
	import SparklesIcon from '@lucide/svelte/icons/sparkles';
	import type { IconComponent } from '$lib/config/icons';
	import { intelApi, type IntelScope } from '$lib/api/intel';
	import { domainPostureApi } from '$lib/api/domain-posture';
	import { GRADE_ORDER, gradeTone, type IntelTab } from '$lib/config/intel';
	import { formatCount } from '$lib/utilities/numbers';
	import { cn } from '$lib/utils';
	import { useIntel } from './intel-loader.svelte';
	import PanelState from './panel-state.svelte';
	import BarList from './bar-list.svelte';

	interface Props {
		scope: IntelScope;
		onOpen: (tab: IntelTab) => void;
	}

	let { scope, onOpen }: Props = $props();

	const view = useIntel(
		() => scope,
		(s) => intelApi.overview(s)
	);
	const mail = useIntel(
		() => scope,
		(s) =>
			s.scanId
				? domainPostureApi.scan(s.projectId, s.scanId)
				: domainPostureApi.project(s.projectId, s)
	);

	interface Line {
		label: string;
		value: number;
		tone?: 'good' | 'warn' | 'bad';
	}

	interface Area {
		tab: IntelTab;
		title: string;
		icon: IconComponent;
		covered: boolean;
		headline: number;
		unit: string;
		lines: Line[];
	}

	const TONE_TEXT = { good: 'text-success', warn: 'text-warning', bad: 'text-destructive' };

	let o = $derived(view.data);
	let m = $derived(mail.data);
	let covered = $derived(
		!!(o && (o.dns.covered || o.tls.covered || o.cloud.covered || o.third_party.covered)) ||
			!!m?.covered
	);
	let tierCount = (key: string) => o?.dns.tiers.find((t) => t.key === key)?.count ?? 0;
	let tlsPoor = $derived(
		(o?.tls.grades ?? [])
			.filter((g) => gradeTone(g.key) === 'poor')
			.reduce((n, g) => n + g.count, 0)
	);
	let mailPoor = $derived(
		Object.entries(m?.mail_grades ?? {})
			.filter(([g]) => gradeTone(g) === 'poor')
			.reduce((n, [, c]) => n + c, 0)
	);

	let areas = $derived<Area[]>(
		o
			? [
					{
						tab: 'dns',
						title: 'DNS intelligence',
						icon: NetworkIcon,
						covered: o.dns.covered,
						headline: o.dns.hosts,
						unit: 'names mapped',
						lines: [
							{ label: 'Behind a CDN', value: tierCount('cdn'), tone: 'good' },
							{ label: 'On cloud compute', value: tierCount('cloud') },
							{
								label: 'Dangling CNAMEs',
								value: o.dns.dangling,
								tone: o.dns.dangling ? 'bad' : 'good'
							}
						]
					},
					{
						tab: 'tls',
						title: 'TLS analysis',
						icon: LockIcon,
						covered: o.tls.covered,
						headline: o.tls.endpoints,
						unit: 'endpoints graded',
						lines: [
							{ label: 'Graded D or F', value: tlsPoor, tone: tlsPoor ? 'bad' : 'good' },
							{
								label: 'Expiring soon',
								value: o.tls.expiring,
								tone: o.tls.expiring ? 'warn' : 'good'
							},
							{
								label: 'Deprecated protocols',
								value: o.tls.deprecated,
								tone: o.tls.deprecated ? 'warn' : 'good'
							}
						]
					},
					{
						tab: 'email',
						title: 'Email security',
						icon: MailIcon,
						covered: !!m?.covered,
						headline: m?.zone_count ?? 0,
						unit: 'mail domains',
						lines: [
							{ label: 'Spoofable', value: m?.spoofable ?? 0, tone: m?.spoofable ? 'bad' : 'good' },
							{ label: 'Graded D or F', value: mailPoor, tone: mailPoor ? 'bad' : 'good' },
							{ label: 'Clean', value: m?.clean ?? 0, tone: 'good' }
						]
					},
					{
						tab: 'cloud',
						title: 'Cloud assets',
						icon: CloudIcon,
						covered: o.cloud.covered,
						headline: o.cloud.assets,
						unit: 'cloud assets',
						lines: [
							{ label: 'Providers', value: o.cloud.providers.length },
							{ label: 'Shielded', value: o.cloud.shielded, tone: 'good' },
							{
								label: 'Exposed origins',
								value: o.cloud.origin_exposed,
								tone: o.cloud.origin_exposed ? 'bad' : 'good'
							}
						]
					},
					{
						tab: 'third-party',
						title: 'Third parties',
						icon: BlocksIcon,
						covered: o.third_party.covered,
						headline: o.third_party.vendors,
						unit: 'vendors',
						lines: [
							{
								label: 'High risk',
								value: o.third_party.high_risk,
								tone: o.third_party.high_risk ? 'warn' : 'good'
							},
							{ label: 'SaaS tenants', value: o.third_party.tenants },
							{ label: 'Categories', value: o.third_party.categories.length }
						]
					}
				]
			: []
	);
</script>

<PanelState
	loading={view.loading || mail.loading}
	error={view.error}
	{covered}
	icon={SparklesIcon}
	emptyTitle="No intelligence yet"
	emptyDescription="Run a scan with the Standard engine to fill DNS, TLS, email, cloud and third-party views."
>
	{#if o}
		<div class="flex flex-col gap-4">
			<div class="grid gap-4 md:grid-cols-2 2xl:grid-cols-5">
				{#each areas as area (area.tab)}
					<button
						type="button"
						onclick={() => onOpen(area.tab)}
						class="group flex flex-col gap-4 rounded-xl border bg-card p-5 text-start shadow-xs transition-colors hover:border-primary/40 hover:bg-accent/30"
					>
						<div class="flex items-center justify-between">
							<span class="flex items-center gap-2 text-sm font-semibold">
								<span
									class="flex size-8 items-center justify-center rounded-lg bg-primary/10 text-primary"
								>
									<area.icon class="size-4" />
								</span>
								{area.title}
							</span>
							<ArrowRightIcon
								class="size-4 text-muted-foreground transition-transform group-hover:translate-x-0.5"
							/>
						</div>
						{#if area.covered}
							<div class="flex items-baseline gap-2">
								<span class="text-3xl font-semibold tracking-tight tabular-nums">
									{formatCount(area.headline)}
								</span>
								<span class="text-xs text-muted-foreground">{area.unit}</span>
							</div>
							<ul class="flex flex-col gap-1.5 text-sm">
								{#each area.lines as line (line.label)}
									<li class="flex items-center justify-between gap-2">
										<span class="text-muted-foreground">{line.label}</span>
										<span class={cn('font-medium tabular-nums', line.tone && TONE_TEXT[line.tone])}>
											{formatCount(line.value)}
										</span>
									</li>
								{/each}
							</ul>
						{:else}
							<span class="text-sm text-muted-foreground">Not collected in these runs.</span>
						{/if}
					</button>
				{/each}
			</div>

			<div class="grid gap-4 lg:grid-cols-3">
				<div class="flex flex-col gap-3 rounded-xl border bg-card p-5 shadow-xs">
					<span class="text-sm font-semibold">TLS grades</span>
					<div class="flex items-end gap-2">
						{#each GRADE_ORDER as letter (letter)}
							{@const n = o.tls.grades.find((g) => g.key === letter)?.count ?? 0}
							{@const max = Math.max(1, ...o.tls.grades.map((g) => g.count))}
							<div class="flex flex-1 flex-col items-center gap-1">
								<span class="text-xs text-muted-foreground tabular-nums">{n}</span>
								<span
									class={cn(
										'w-full rounded-t-md',
										gradeTone(letter) === 'good'
											? 'bg-success/70'
											: gradeTone(letter) === 'fair'
												? 'bg-warning/70'
												: 'bg-destructive/70'
									)}
									style="height: {Math.max(4, (n / max) * 96)}px"
								></span>
								<span class="text-xs font-medium">{letter}</span>
							</div>
						{/each}
					</div>
				</div>
				<div class="flex flex-col gap-3 rounded-xl border bg-card p-5 shadow-xs">
					<span class="text-sm font-semibold">Cloud providers</span>
					<BarList items={o.cloud.providers} limit={6} />
				</div>
				<div class="flex flex-col gap-3 rounded-xl border bg-card p-5 shadow-xs">
					<span class="text-sm font-semibold">Vendor categories</span>
					<BarList items={o.third_party.categories} limit={6} barClass="bg-info/70" />
				</div>
			</div>
		</div>
	{/if}
</PanelState>
