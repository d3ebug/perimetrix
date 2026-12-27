<script lang="ts">
	import BlocksIcon from '@lucide/svelte/icons/blocks';
	import TriangleAlertIcon from '@lucide/svelte/icons/triangle-alert';
	import BuildingIcon from '@lucide/svelte/icons/building-2';
	import LayersIcon from '@lucide/svelte/icons/layers';
	import { Input } from '$lib/components/ui/input';
	import { Button } from '$lib/components/ui/button';
	import { intelApi, type IntelScope } from '$lib/api/intel';
	import { CATEGORY_LABELS, RISK_LABELS, SOURCE_LABELS, VendorRisk } from '$lib/config/intel';
	import { plural } from '$lib/utilities/strings';
	import { cn } from '$lib/utils';
	import { useIntel } from './intel-loader.svelte';
	import PanelState from './panel-state.svelte';
	import StatTile from './stat-tile.svelte';
	import BarList from './bar-list.svelte';
	import IntelCard from './intel-card.svelte';
	import ChipList from './chip-list.svelte';

	interface Props {
		scope: IntelScope;
	}

	let { scope }: Props = $props();

	const RISK_TONE: Record<string, string> = {
		[VendorRisk.HIGH]: 'bg-destructive/12 text-destructive',
		[VendorRisk.MEDIUM]: 'bg-warning/12 text-warning',
		[VendorRisk.LOW]: 'bg-muted text-muted-foreground'
	};

	const view = useIntel(
		() => scope,
		(s) => intelApi.thirdParty(s)
	);

	let search = $state('');
	let category = $state<string | null>(null);
	let highOnly = $state(false);

	let summary = $derived(view.data);
	let rows = $derived(
		(summary?.rows ?? []).filter((r) => {
			if (category && r.category !== category) return false;
			if (highOnly && r.risk !== VendorRisk.HIGH) return false;
			if (!search) return true;
			const needle = search.toLowerCase();
			return r.service.toLowerCase().includes(needle) || r.domains.some((d) => d.includes(needle));
		})
	);
	let tenants = $derived(rows.filter((r) => r.tenant));
	let dependencies = $derived(rows.filter((r) => !r.tenant));
</script>

<PanelState
	loading={view.loading}
	error={view.error}
	covered={summary?.covered}
	icon={BlocksIcon}
	emptyTitle="No third parties found yet"
	emptyDescription="Runs with the third-party intelligence stage enabled map vendors and SaaS tenants here."
>
	{#if summary}
		<div class="flex flex-col gap-4">
			<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<StatTile
					label="Vendors"
					value={summary.vendors}
					detail={plural(summary.categories.length, 'category', 'categories')}
					icon={BlocksIcon}
				/>
				<StatTile
					label="High-risk vendors"
					value={summary.high_risk}
					detail="Identity, payments, mail and code"
					icon={TriangleAlertIcon}
					tone={summary.high_risk ? 'warn' : 'good'}
					onclick={() => (highOnly = !highOnly)}
				/>
				<StatTile
					label="SaaS tenants"
					value={summary.tenants}
					detail="Named after the target"
					icon={BuildingIcon}
				/>
				<StatTile label="Evidence sources" value={summary.sources.length} icon={LayersIcon} />
			</div>

			<div class="grid gap-4 lg:grid-cols-2">
				<IntelCard title="Categories" description="Vendors per kind of service">
					<BarList
						items={summary.categories}
						limit={12}
						active={category}
						onPick={(k) => (category = category === k ? null : k)}
					/>
				</IntelCard>
				<IntelCard title="Evidence" description="Records and pages that name each vendor">
					<BarList items={summary.sources} barClass="bg-info/70" limit={10} />
				</IntelCard>
			</div>

			<div class="flex flex-wrap items-center gap-2">
				<Input class="h-8 w-64" placeholder="Filter vendors or domains" bind:value={search} />
				{#if category || highOnly}
					<Button
						size="sm"
						variant="ghost"
						onclick={() => {
							category = null;
							highOnly = false;
						}}
					>
						Clear filters
					</Button>
				{/if}
			</div>

			{#if tenants.length}
				<IntelCard
					title="SaaS tenants"
					description="Tenants that answered at a predictable address"
				>
					<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
						{#each tenants as row (row.id)}
							<div class="flex flex-col gap-1 rounded-lg border p-3">
								<span class="flex items-center justify-between gap-2">
									<span class="text-sm font-medium">{row.service}</span>
									<span class="text-xs text-muted-foreground tabular-nums">
										HTTP {row.status_code}
									</span>
								</span>
								{#if row.url}
									<span class="truncate font-mono text-xs text-muted-foreground">{row.url}</span>
								{/if}
							</div>
						{/each}
					</div>
				</IntelCard>
			{/if}

			<div class="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
				{#each dependencies as row (row.id)}
					<div class="flex flex-col gap-3 rounded-xl border bg-card p-4 shadow-xs">
						<div class="flex items-start justify-between gap-3">
							<div class="flex min-w-0 flex-col">
								<span class="truncate text-sm font-semibold">{row.service}</span>
								<span class="text-xs text-muted-foreground">
									{CATEGORY_LABELS[row.category] ?? row.category}
								</span>
							</div>
							<span class={cn('rounded px-1.5 py-0.5 text-2xs font-medium', RISK_TONE[row.risk])}>
								{RISK_LABELS[row.risk] ?? row.risk} risk
							</span>
						</div>
						{#if row.domains.length}
							<ChipList values={row.domains} limit={3} />
						{/if}
						<div class="flex flex-wrap gap-1">
							{#each row.sources as source (source)}
								<span class="rounded-full border px-2 py-0.5 text-2xs text-muted-foreground">
									{SOURCE_LABELS[source] ?? source}
								</span>
							{/each}
						</div>
						{#if row.seen_on.length}
							<span class="text-xs text-muted-foreground">
								Seen on {plural(row.seen_on.length, 'host', 'hosts')}
							</span>
						{/if}
					</div>
				{/each}
			</div>
		</div>
	{/if}
</PanelState>
