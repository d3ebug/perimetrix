<script lang="ts">
	import type { IconComponent } from '$lib/config/icons';
	import { formatCount } from '$lib/utilities/numbers';
	import { cn } from '$lib/utils';

	interface Props {
		label: string;
		value: number;
		detail?: string;
		icon?: IconComponent;
		tone?: 'neutral' | 'good' | 'warn' | 'bad';
		onclick?: () => void;
	}

	let { label, value, detail, icon: Icon, tone = 'neutral', onclick }: Props = $props();

	const ACCENT = {
		neutral: 'text-primary bg-primary/10',
		good: 'text-success bg-success/10',
		warn: 'text-warning bg-warning/10',
		bad: 'text-destructive bg-destructive/10'
	} as const;
</script>

<svelte:element
	this={onclick ? 'button' : 'div'}
	type={onclick ? 'button' : undefined}
	role={onclick ? undefined : 'group'}
	{onclick}
	class={cn(
		'group relative flex flex-col gap-3 overflow-hidden rounded-xl border bg-card p-4 text-start shadow-xs transition-colors',
		onclick && 'cursor-pointer hover:border-primary/40 hover:bg-accent/40'
	)}
>
	<div class="flex items-center justify-between gap-2">
		<span class="text-xs font-medium text-muted-foreground">{label}</span>
		{#if Icon}
			<span class={cn('flex size-7 items-center justify-center rounded-lg', ACCENT[tone])}>
				<Icon class="size-4" />
			</span>
		{/if}
	</div>
	<span class="text-3xl leading-none font-semibold tracking-tight tabular-nums">
		{formatCount(value)}
	</span>
	{#if detail}
		<span class="text-xs text-muted-foreground">{detail}</span>
	{/if}
</svelte:element>
