<script lang="ts">
	import NetworkIcon from '@lucide/svelte/icons/network';
	import LockIcon from '@lucide/svelte/icons/lock';
	import CloudIcon from '@lucide/svelte/icons/cloud';
	import BlocksIcon from '@lucide/svelte/icons/blocks';
	import ArrowRightIcon from '@lucide/svelte/icons/arrow-right';
	import type { IconComponent } from '$lib/config/icons';
	import { intelApi, type IntelScope } from '$lib/api/intel';
	import { ROUTES, routeLabels } from '$lib/config/routes';
	import { gradeTone, type IntelTab } from '$lib/config/intel';
	import { formatCount } from '$lib/utilities/numbers';
	import { cn } from '$lib/utils';
	import { useIntel } from './intel-loader.svelte';

	interface Props {
		scope: IntelScope;
	}

	let { scope }: Props = $props();

	const view = useIntel(
		() => scope,
		(s) => intelApi.overview(s)
	);

	interface Item {
		tab: IntelTab;
		label: string;
		icon: IconComponent;
		value: number;
		alert: number;
		alertLabel: string;
	}

	let o = $derived(view.data);
	let items = $derived<Item[]>(
		o
			? [
					{
						tab: 'dns',
						label: 'Names mapped',
						icon: NetworkIcon,
						value: o.dns.hosts,
						alert: o.dns.dangling,
						alertLabel: 'dangling'
					},
					{
						tab: 'tls',
						label: 'TLS endpoints',
						icon: LockIcon,
						value: o.tls.endpoints,
						alert: o.tls.grades
							.filter((g) => gradeTone(g.key) === 'poor')
							.reduce((n, g) => n + g.count, 0),
						alertLabel: 'at D or F'
					},
					{
						tab: 'cloud',
						label: 'Cloud assets',
						icon: CloudIcon,
						value: o.cloud.assets,
						alert: o.cloud.origin_exposed,
						alertLabel: 'exposed origins'
					},
					{
						tab: 'third-party',
						label: 'Vendors',
						icon: BlocksIcon,
						value: o.third_party.vendors,
						alert: o.third_party.high_risk,
						alertLabel: 'high risk'
					}
				]
			: []
	);
	let shown = $derived(
		!!o && (o.dns.covered || o.tls.covered || o.cloud.covered || o.third_party.covered)
	);
</script>

{#if shown}
	<section
		class="grid overflow-hidden rounded-xl border bg-card sm:grid-cols-2 xl:grid-cols-4"
		aria-label={routeLabels.intelligence}
	>
		{#each items as item, i (item.tab)}
			<a
				href={ROUTES.intelligence(item.tab)}
				class={cn(
					'group flex items-center gap-3 px-4 py-3 transition-colors hover:bg-accent/40',
					i > 0 && 'border-t sm:border-t-0 sm:border-s'
				)}
			>
				<span class="flex size-9 items-center justify-center rounded-lg bg-primary/10 text-primary">
					<item.icon class="size-4" />
				</span>
				<span class="flex min-w-0 flex-1 flex-col">
					<span class="text-xs text-muted-foreground">{item.label}</span>
					<span class="flex items-baseline gap-2">
						<span class="text-lg font-semibold tabular-nums">{formatCount(item.value)}</span>
						{#if item.alert}
							<span class="text-xs font-medium text-destructive tabular-nums">
								{formatCount(item.alert)}
								{item.alertLabel}
							</span>
						{/if}
					</span>
				</span>
				<ArrowRightIcon
					class="size-4 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100"
				/>
			</a>
		{/each}
	</section>
{/if}
