<script lang="ts">
	import LockIcon from '@lucide/svelte/icons/lock';
	import ClockAlertIcon from '@lucide/svelte/icons/clock-alert';
	import ShieldAlertIcon from '@lucide/svelte/icons/shield-alert';
	import BadgeCheckIcon from '@lucide/svelte/icons/badge-check';
	import * as Table from '$lib/components/ui/table';
	import { Input } from '$lib/components/ui/input';
	import { Button } from '$lib/components/ui/button';
	import { intelApi, type IntelScope } from '$lib/api/intel';
	import { GRADE_ORDER, TLS_ISSUE_LABELS, TLS_ISSUE_SEVERITY, gradeTone } from '$lib/config/intel';
	import { formatDate } from '$lib/utilities/dates';
	import { plural } from '$lib/utilities/strings';
	import { cn } from '$lib/utils';
	import { useIntel } from './intel-loader.svelte';
	import PanelState from './panel-state.svelte';
	import StatTile from './stat-tile.svelte';
	import BarList from './bar-list.svelte';
	import IntelCard from './intel-card.svelte';
	import GradeBadge from './grade-badge.svelte';

	interface Props {
		scope: IntelScope;
	}

	let { scope }: Props = $props();

	const PAGE = 200;
	const SEVERITY_TONE = {
		high: 'bg-destructive/12 text-destructive',
		medium: 'bg-warning/12 text-warning',
		low: 'bg-info/12 text-info',
		info: 'bg-muted text-muted-foreground'
	} as const;
	const GRADE_BAR = {
		good: 'bg-success',
		fair: 'bg-warning',
		poor: 'bg-destructive',
		none: 'bg-muted-foreground'
	} as const;

	const view = useIntel(
		() => scope,
		(s) => intelApi.tls(s)
	);

	let search = $state('');
	let grade = $state<string | null>(null);
	let issue = $state<string | null>(null);
	let limit = $state(PAGE);

	let summary = $derived(view.data);
	let total = $derived(Math.max(1, summary?.endpoints ?? 1));
	let good = $derived(
		(summary?.grades ?? [])
			.filter((g) => gradeTone(g.key) === 'good')
			.reduce((n, g) => n + g.count, 0)
	);
	let rows = $derived(
		(summary?.rows ?? []).filter((r) => {
			if (grade && r.grade !== grade) return false;
			if (issue && !r.issues.includes(issue)) return false;
			if (!search) return true;
			const needle = search.toLowerCase();
			return (
				r.host.includes(needle) ||
				(r.issuer ?? '').toLowerCase().includes(needle) ||
				r.sans.some((s) => s.includes(needle))
			);
		})
	);
</script>

<PanelState
	loading={view.loading}
	error={view.error}
	covered={summary?.covered}
	icon={LockIcon}
	emptyTitle="No TLS analysis yet"
	emptyDescription="Runs with the TLS analysis stage enabled grade every HTTPS endpoint here."
>
	{#if summary}
		<div class="flex flex-col gap-4">
			<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<StatTile
					label="Endpoints graded"
					value={summary.endpoints}
					detail="{Math.round((good / total) * 100)}% at A or better"
					icon={BadgeCheckIcon}
					tone="good"
				/>
				<StatTile
					label="Expired"
					value={summary.expired}
					icon={ShieldAlertIcon}
					tone={summary.expired ? 'bad' : 'good'}
					onclick={() => (issue = issue === 'expired' ? null : 'expired')}
				/>
				<StatTile
					label="Expiring within 30 days"
					value={summary.expiring}
					icon={ClockAlertIcon}
					tone={summary.expiring ? 'warn' : 'good'}
					onclick={() => (issue = issue === 'expiring_soon' ? null : 'expiring_soon')}
				/>
				<StatTile
					label="Deprecated protocols"
					value={summary.deprecated}
					detail="SSL 3.0, TLS 1.0 or TLS 1.1 accepted"
					icon={LockIcon}
					tone={summary.deprecated ? 'warn' : 'good'}
				/>
			</div>

			<div class="grid gap-4 lg:grid-cols-3">
				<IntelCard title="Grades" description="A+ to F per endpoint">
					<div class="flex flex-col gap-3">
						<div class="flex h-3 overflow-hidden rounded-full bg-muted">
							{#each GRADE_ORDER as letter (letter)}
								{@const n = summary.grades.find((g) => g.key === letter)?.count ?? 0}
								{#if n}
									<span
										class={GRADE_BAR[gradeTone(letter)]}
										style="width: {(n / total) * 100}%; opacity: {letter === 'A+' || letter === 'D'
											? 0.75
											: 1}"
										title="{letter}: {n}"
									></span>
								{/if}
							{/each}
						</div>
						<div class="flex flex-wrap gap-2">
							{#each GRADE_ORDER as letter (letter)}
								{@const n = summary.grades.find((g) => g.key === letter)?.count ?? 0}
								<button
									type="button"
									class={cn(
										'flex items-center gap-2 rounded-lg border px-2 py-1 text-xs hover:bg-accent/60',
										grade === letter && 'border-primary bg-accent'
									)}
									onclick={() => (grade = grade === letter ? null : letter)}
								>
									<GradeBadge grade={letter} />
									<span class="tabular-nums">{n}</span>
								</button>
							{/each}
						</div>
					</div>
				</IntelCard>
				<IntelCard title="Issues" description="Findings behind each grade">
					{#if summary.issues.length}
						<BarList
							items={summary.issues}
							barClass="bg-warning/80"
							active={issue}
							onPick={(k) => (issue = issue === k ? null : k)}
						/>
					{:else}
						<p class="text-sm text-muted-foreground">No issues found.</p>
					{/if}
				</IntelCard>
				<IntelCard title="Issuers" description="Certificate authorities in use">
					<BarList items={summary.issuers} barClass="bg-info/70" />
				</IntelCard>
			</div>

			<IntelCard title="Endpoints" description="Protocol, cipher and certificate per port" flush>
				{#snippet meta()}
					<span class="tabular-nums">{plural(rows.length, 'endpoint', 'endpoints')}</span>
				{/snippet}
				<div class="flex flex-wrap items-center gap-2 border-b px-5 py-3">
					<Input class="h-8 w-64" placeholder="Filter hosts, issuers or SANs" bind:value={search} />
					{#if grade || issue}
						<Button
							size="sm"
							variant="ghost"
							onclick={() => {
								grade = null;
								issue = null;
							}}
						>
							Clear filters
						</Button>
					{/if}
				</div>
				<Table.Root>
					<Table.Header>
						<Table.Row>
							<Table.Head class="w-14">Grade</Table.Head>
							<Table.Head>Endpoint</Table.Head>
							<Table.Head>Protocols</Table.Head>
							<Table.Head>Certificate</Table.Head>
							<Table.Head>Expires</Table.Head>
							<Table.Head>Issues</Table.Head>
						</Table.Row>
					</Table.Header>
					<Table.Body>
						{#each rows.slice(0, limit) as row (row.id)}
							<Table.Row>
								<Table.Cell><GradeBadge grade={row.grade} /></Table.Cell>
								<Table.Cell class="font-mono text-xs">
									{row.host}<span class="text-muted-foreground">:{row.port}</span>
								</Table.Cell>
								<Table.Cell class="text-xs">
									<span class="flex flex-col">
										<span>{row.versions.join(', ') || row.tls_version || ''}</span>
										{#if row.cipher}
											<span class="font-mono text-2xs text-muted-foreground">{row.cipher}</span>
										{/if}
									</span>
								</Table.Cell>
								<Table.Cell class="text-xs">
									<span class="flex flex-col">
										<span class="font-mono">{row.subject_cn ?? ''}</span>
										<span class="text-muted-foreground">{row.issuer ?? ''}</span>
									</span>
								</Table.Cell>
								<Table.Cell class="text-xs tabular-nums">
									{#if row.not_after}
										<span class="flex flex-col">
											<span>{formatDate(row.not_after)}</span>
											{#if row.days_left !== null}
												<span
													class={row.days_left < 0
														? 'text-destructive'
														: row.days_left <= 30
															? 'text-warning'
															: 'text-muted-foreground'}
												>
													{row.days_left < 0
														? `${-row.days_left} days ago`
														: `${row.days_left} days left`}
												</span>
											{/if}
										</span>
									{/if}
								</Table.Cell>
								<Table.Cell>
									<span class="flex flex-wrap gap-1">
										{#each row.issues as key (key)}
											<span
												class={cn(
													'rounded px-1.5 py-0.5 text-2xs font-medium',
													SEVERITY_TONE[TLS_ISSUE_SEVERITY[key] ?? 'info']
												)}
											>
												{TLS_ISSUE_LABELS[key] ?? key}
											</span>
										{/each}
									</span>
								</Table.Cell>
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
