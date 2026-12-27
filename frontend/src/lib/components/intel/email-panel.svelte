<script lang="ts">
	import MailIcon from '@lucide/svelte/icons/mail';
	import MailWarningIcon from '@lucide/svelte/icons/mail-warning';
	import MailCheckIcon from '@lucide/svelte/icons/mail-check';
	import ServerIcon from '@lucide/svelte/icons/server';
	import { domainPostureApi } from '$lib/api/domain-posture';
	import type { IntelScope } from '$lib/api/intel';
	import { CHECK_BY_KEY, FACT_CHIP, sortChecks, zoneFacts } from '$lib/config/domain-posture';
	import { TONE_DOT } from '$lib/config/hygiene';
	import { GRADE_ORDER } from '$lib/config/intel';
	import { plural } from '$lib/utilities/strings';
	import { cn } from '$lib/utils';
	import { useIntel } from './intel-loader.svelte';
	import PanelState from './panel-state.svelte';
	import StatTile from './stat-tile.svelte';
	import IntelCard from './intel-card.svelte';
	import GradeBadge from './grade-badge.svelte';

	interface Props {
		scope: IntelScope;
	}

	let { scope }: Props = $props();

	const view = useIntel(
		() => scope,
		(s) =>
			s.scanId
				? domainPostureApi.scan(s.projectId, s.scanId)
				: domainPostureApi.project(s.projectId, s)
	);

	let grade = $state<string | null>(null);

	let summary = $derived(view.data);
	let zones = $derived((summary?.zones ?? []).filter((z) => !grade || z.mail_grade === grade));
	let failing = $derived(
		(summary?.checks ?? []).filter((c) => c.failing > 0).sort((a, b) => b.failing - a.failing)
	);
</script>

<PanelState
	loading={view.loading}
	error={view.error}
	covered={summary?.covered}
	icon={MailIcon}
	emptyTitle="No email posture yet"
	emptyDescription="Runs with the domain posture stage enabled grade each mail domain here."
>
	{#if summary}
		<div class="flex flex-col gap-4">
			<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
				<StatTile
					label="Zones checked"
					value={summary.zone_count}
					detail={plural(summary.mail_hosts, 'mail host', 'mail hosts')}
					icon={MailIcon}
				/>
				<StatTile
					label="Spoofable"
					value={summary.spoofable}
					detail="Mail can be sent in the zone's name"
					icon={MailWarningIcon}
					tone={summary.spoofable ? 'bad' : 'good'}
				/>
				<StatTile label="Clean" value={summary.clean} icon={MailCheckIcon} tone="good" />
				<StatTile
					label="With warnings"
					value={summary.warning}
					icon={ServerIcon}
					tone={summary.warning ? 'warn' : 'good'}
				/>
			</div>

			<div class="grid gap-4 lg:grid-cols-3">
				<IntelCard title="Mail grades" description="SPF, DMARC, DKIM, MTA-STS, BIMI and DANE">
					<div class="flex flex-wrap gap-2">
						{#each GRADE_ORDER.filter((g) => g !== 'A+') as letter (letter)}
							<button
								type="button"
								class={cn(
									'flex items-center gap-2 rounded-lg border px-2 py-1 text-xs hover:bg-accent/60',
									grade === letter && 'border-primary bg-accent'
								)}
								onclick={() => (grade = grade === letter ? null : letter)}
							>
								<GradeBadge grade={letter} />
								<span class="tabular-nums">{summary.mail_grades?.[letter] ?? 0}</span>
							</button>
						{/each}
					</div>
				</IntelCard>
				<IntelCard
					class="lg:col-span-2"
					title="Failing checks"
					description="Fix first from the top"
				>
					{#if failing.length}
						<ul class="flex flex-col divide-y">
							{#each failing as check (check.key)}
								{@const spec = CHECK_BY_KEY[check.key]}
								<li class="flex items-start gap-3 py-2 first:pt-0 last:pb-0">
									<span
										class="mt-1.5 size-1.5 shrink-0 rounded-full {TONE_DOT[spec?.tone ?? 'info']}"
										aria-hidden="true"
									></span>
									<span class="flex min-w-0 flex-1 flex-col">
										<span class="text-sm font-medium">{spec?.label ?? check.key}</span>
										<span class="text-xs text-muted-foreground">{spec?.fix}</span>
									</span>
									<span class="text-xs text-muted-foreground tabular-nums">
										{check.failing} of {check.applicable}
									</span>
								</li>
							{/each}
						</ul>
					{:else}
						<p class="text-sm text-muted-foreground">Every check passes.</p>
					{/if}
				</IntelCard>
			</div>

			<div class="grid gap-3 xl:grid-cols-2">
				{#each zones as z (z.zone)}
					{@const issues = sortChecks(z.posture_issues)}
					<div class="flex flex-col gap-3 rounded-xl border bg-card p-4 shadow-xs">
						<div class="flex items-center justify-between gap-3">
							<span class="flex min-w-0 flex-col">
								<span class="truncate font-mono text-sm font-medium">{z.zone}</span>
								<span class="text-xs text-muted-foreground">
									{z.parent ? `Mail host under ${z.parent}` : plural(z.hosts, 'host', 'hosts')}
								</span>
							</span>
							<GradeBadge grade={z.mail_grade} size="lg" />
						</div>
						<div class="flex flex-wrap gap-1.5">
							{#each zoneFacts(z) as fact (fact.key)}
								<span
									class={cn('rounded-md border px-2 py-0.5 text-xs', FACT_CHIP[fact.tone])}
									title={fact.hint}
								>
									<span class="font-medium">{fact.label}</span>
									{fact.value}
								</span>
							{/each}
						</div>
						{#if issues.length}
							<ul class="flex flex-col gap-1">
								{#each issues as key (key)}
									<li class="flex items-center gap-2 text-xs">
										<span
											class="size-1.5 rounded-full {TONE_DOT[CHECK_BY_KEY[key]?.tone ?? 'info']}"
											aria-hidden="true"
										></span>
										{CHECK_BY_KEY[key]?.label ?? key}
									</li>
								{/each}
							</ul>
						{/if}
					</div>
				{/each}
			</div>
		</div>
	{/if}
</PanelState>
