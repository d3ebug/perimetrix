<script lang="ts">
	import CloudIcon from '@lucide/svelte/icons/cloud';
	import ShieldCheckIcon from '@lucide/svelte/icons/shield-check';
	import ServerCrashIcon from '@lucide/svelte/icons/server-crash';
	import DatabaseIcon from '@lucide/svelte/icons/database';
	import * as Table from '$lib/components/ui/table';
	import { Input } from '$lib/components/ui/input';
	import { Button } from '$lib/components/ui/button';
	import { intelApi, type IntelScope } from '$lib/api/intel';
	import { RESOURCE_LABELS } from '$lib/config/intel';
	import { plural } from '$lib/utilities/strings';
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

	const view = useIntel(
		() => scope,
		(s) => intelApi.cloud(s)
	);

	let search = $state('');
	let provider = $state<string | null>(null);
	let resource = $state<string | null>(null);
	let exposedOnly = $state(false);
	let limit = $state(PAGE);

	let summary = $derived(view.data);
	let rows = $derived(
		(summary?.rows ?? []).filter((r) => {
			if (provider && r.provider !== provider) return false;
			if (resource && r.resource_type !== resource) return false;
			if (exposedOnly && !r.origin_exposed) return false;
			if (!search) return true;
			const needle = search.toLowerCase();
			return (
				r.host.includes(needle) ||
				r.service.toLowerCase().includes(needle) ||
				r.ips.some((ip) => ip.includes(needle))
			);
		})
	);
</script>

<PanelState
	loading={view.loading}
	error={view.error}
	covered={summary?.covered}
	icon={CloudIcon}
	emptyTitle="No cloud assets yet"
	emptyDescription="Runs with the cloud asset discovery stage enabled list providers and services here."
>
	{#if summary}
		<div class="flex flex-col gap-4">
			<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<StatTile
					label="Cloud assets"
					value={summary.assets}
					detail={plural(summary.providers.length, 'provider', 'providers')}
					icon={CloudIcon}
				/>
				<StatTile
					label="Behind an edge or WAF"
					value={summary.shielded}
					icon={ShieldCheckIcon}
					tone="good"
				/>
				<StatTile
					label="Origins without a shield"
					value={summary.origin_exposed}
					detail="Compute reachable directly"
					icon={ServerCrashIcon}
					tone={summary.origin_exposed ? 'bad' : 'good'}
					onclick={() => (exposedOnly = !exposedOnly)}
				/>
				<StatTile
					label="Object storage"
					value={summary.storage}
					icon={DatabaseIcon}
					onclick={() => (resource = resource === 'object_storage' ? null : 'object_storage')}
				/>
			</div>

			<div class="grid gap-4 lg:grid-cols-2">
				<IntelCard title="Providers" description="Hosts per cloud or edge network">
					<BarList
						items={summary.providers}
						active={provider}
						onPick={(k) => (provider = provider === k ? null : k)}
					/>
				</IntelCard>
				<IntelCard title="Resource types" description="Service type behind each host">
					<BarList
						items={summary.resources}
						barClass="bg-info/70"
						active={resource}
						onPick={(k) => (resource = resource === k ? null : k)}
					/>
				</IntelCard>
			</div>

			<IntelCard title="Inventory" description="Provider, service and shield per host" flush>
				{#snippet meta()}
					<span class="tabular-nums">{plural(rows.length, 'asset', 'assets')}</span>
				{/snippet}
				<div class="flex flex-wrap items-center gap-2 border-b px-5 py-3">
					<Input class="h-8 w-64" placeholder="Filter hosts, services or IPs" bind:value={search} />
					{#if provider || resource || exposedOnly}
						<Button
							size="sm"
							variant="ghost"
							onclick={() => {
								provider = null;
								resource = null;
								exposedOnly = false;
							}}
						>
							Clear filters
						</Button>
					{/if}
				</div>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head>Host</Table.Head>
							<Table.Head>Provider</Table.Head>
							<Table.Head>Service</Table.Head>
							<Table.Head>Type</Table.Head>
							<Table.Head>Shield</Table.Head>
							<Table.Head>Evidence</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each rows.slice(0, limit) as row (row.id)}
							<Table.Row>
								<Table.Cell class="font-mono text-xs">{row.host}</Table.Cell>
								<Table.Cell class="text-xs font-medium">{row.provider}</Table.Cell>
								<Table.Cell class="text-xs">{row.service}</Table.Cell>
								<Table.Cell class="text-xs">
									{RESOURCE_LABELS[row.resource_type] ?? row.resource_type}
								</Table.Cell>
								<Table.Cell class="text-xs">
									{#if row.shield}
										<span class="rounded bg-success/12 px-1.5 py-0.5 font-medium text-success">
											{row.shield}
										</span>
									{:else if row.origin_exposed}
										<span
											class="rounded bg-destructive/12 px-1.5 py-0.5 font-medium text-destructive"
										>
											Exposed origin
										</span>
									{:else}
										<span class="text-muted-foreground">None</span>
									{/if}
								</Table.Cell>
								<Table.Cell><ChipList values={row.evidence} limit={2} mono={false} /></Table.Cell>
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
