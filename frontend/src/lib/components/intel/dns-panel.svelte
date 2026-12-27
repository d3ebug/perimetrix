<script lang="ts">
	import NetworkIcon from '@lucide/svelte/icons/network';
	import ShieldIcon from '@lucide/svelte/icons/shield';
	import CloudIcon from '@lucide/svelte/icons/cloud';
	import UnlinkIcon from '@lucide/svelte/icons/unlink';
	import * as Table from '$lib/components/ui/table';
	import { Input } from '$lib/components/ui/input';
	import { Button } from '$lib/components/ui/button';
	import { intelApi, type IntelScope } from '$lib/api/intel';
	import { TIER_LABELS, TIER_SHORT, HostTier } from '$lib/config/intel';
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

	const PAGE = 200;
	const TIER_TONE: Record<string, string> = {
		[HostTier.CDN]: 'bg-info/12 text-info',
		[HostTier.CLOUD]: 'bg-primary/12 text-primary',
		[HostTier.DIRECT]: 'bg-warning/12 text-warning',
		[HostTier.UNRESOLVED]: 'bg-muted text-muted-foreground'
	};

	const view = useIntel(
		() => scope,
		(s) => intelApi.dns(s)
	);

	let search = $state('');
	let tier = $state<string | null>(null);
	let danglingOnly = $state(false);
	let limit = $state(PAGE);

	let summary = $derived(view.data);
	let count = (key: string) => summary?.tiers.find((t) => t.key === key)?.count ?? 0;
	let rows = $derived(
		(summary?.rows ?? []).filter((r) => {
			if (tier && r.tier !== tier) return false;
			if (danglingOnly && !r.dangling) return false;
			if (!search) return true;
			const needle = search.toLowerCase();
			return (
				r.host.includes(needle) ||
				r.cname_chain.some((c) => c.includes(needle)) ||
				r.a.some((ip) => ip.includes(needle)) ||
				(r.provider ?? '').toLowerCase().includes(needle)
			);
		})
	);
</script>

<PanelState
	loading={view.loading}
	error={view.error}
	covered={summary?.covered}
	icon={NetworkIcon}
	emptyTitle="No DNS intelligence yet"
	emptyDescription="Runs with the DNS intelligence stage enabled fill this view."
>
	{#if summary}
		<div class="flex flex-col gap-4">
			<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<StatTile
					label="Names mapped"
					value={summary.hosts}
					detail={plural(summary.resolving, 'name resolves', 'names resolve')}
					icon={NetworkIcon}
				/>
				<StatTile
					label="Behind a CDN or WAF"
					value={count(HostTier.CDN)}
					icon={ShieldIcon}
					tone="good"
					onclick={() => (tier = tier === HostTier.CDN ? null : HostTier.CDN)}
				/>
				<StatTile
					label="On cloud compute"
					value={count(HostTier.CLOUD)}
					icon={CloudIcon}
					onclick={() => (tier = tier === HostTier.CLOUD ? null : HostTier.CLOUD)}
				/>
				<StatTile
					label="Dangling CNAMEs"
					value={summary.dangling}
					detail="Takeover candidates"
					icon={UnlinkIcon}
					tone={summary.dangling ? 'bad' : 'good'}
					onclick={() => (danglingOnly = !danglingOnly)}
				/>
			</div>

			<div class="grid gap-4 lg:grid-cols-2">
				<IntelCard title="Hosting tiers" description="CDN, cloud, direct or unresolved">
					<BarList
						items={summary.tiers}
						active={tier}
						onPick={(k) => (tier = tier === k ? null : k)}
					/>
				</IntelCard>
				<IntelCard title="Providers" description="Edge and cloud networks seen">
					{#if summary.providers.length}
						<BarList items={summary.providers} barClass="bg-info/70" />
					{:else}
						<p class="text-sm text-muted-foreground">No provider named.</p>
					{/if}
				</IntelCard>
			</div>

			<IntelCard title="Names" description="CNAME chains, addresses and reverse names" flush>
				{#snippet meta()}
					<span class="tabular-nums">{plural(rows.length, 'name', 'names')}</span>
				{/snippet}
				<div class="flex flex-wrap items-center gap-2 border-b px-5 py-3">
					<Input class="h-8 w-64" placeholder="Filter names, CNAMEs or IPs" bind:value={search} />
					{#if tier || danglingOnly}
						<Button
							size="sm"
							variant="ghost"
							onclick={() => {
								tier = null;
								danglingOnly = false;
							}}
						>
							Clear filters
						</Button>
					{/if}
				</div>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Name</Table.Head>
							<Table.Head>Tier</Table.Head>
							<Table.Head>Provider</Table.Head>
							<Table.Head>CNAME chain</Table.Head>
							<Table.Head>Addresses</Table.Head>
							<Table.Head>Reverse names</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each rows.slice(0, limit) as row (row.id)}
							<Table.Row>
								<Table.Cell class="font-mono text-xs">
									<span class="flex items-center gap-2">
										{row.host}
										{#if row.dangling}
											<span
												class="rounded bg-destructive/12 px-1.5 py-0.5 font-sans text-2xs font-medium text-destructive"
												title="Points at {row.dangling_target}, which does not resolve"
											>
												Dangling
											</span>
										{/if}
									</span>
								</Table.Cell>
								<Table.Cell>
									<span
										class={cn('rounded px-1.5 py-0.5 text-xs font-medium', TIER_TONE[row.tier])}
										title={TIER_LABELS[row.tier]}
									>
										{TIER_SHORT[row.tier] ?? row.tier}
									</span>
								</Table.Cell>
								<Table.Cell class="text-xs">
									{row.provider ?? ''}
									{#if row.asn}
										<span class="text-muted-foreground tabular-nums">AS{row.asn}</span>
									{/if}
								</Table.Cell>
								<Table.Cell><ChipList values={row.cname_chain} limit={2} /></Table.Cell>
								<Table.Cell><ChipList values={[...row.a, ...row.aaaa]} limit={2} /></Table.Cell>
								<Table.Cell><ChipList values={row.ptr} limit={1} /></Table.Cell>
							</Table.Row>
						{/each}
					</Table.Body>
				</Table.Root>
				{#if rows.length > limit}
					<div class="flex justify-center border-t p-3">
						<Button size="sm" variant="outline" onclick={() => (limit += PAGE)}>
							Show {Math.min(PAGE, rows.length - limit)} more
						</Button>
					</div>
				{/if}
			</IntelCard>
		</div>
	{/if}
</PanelState>
