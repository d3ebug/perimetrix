<script lang="ts">
	import { gradeTone } from '$lib/config/intel';
	import { cn } from '$lib/utils';

	interface Props {
		grade: string | null | undefined;
		size?: 'sm' | 'lg';
		class?: string;
	}

	let { grade, size = 'sm', class: className }: Props = $props();

	const TONE = {
		good: 'bg-success/12 text-success ring-success/30',
		fair: 'bg-warning/12 text-warning ring-warning/30',
		poor: 'bg-destructive/12 text-destructive ring-destructive/30',
		none: 'bg-muted text-muted-foreground ring-border'
	} as const;
</script>

<span
	class={cn(
		'inline-flex shrink-0 items-center justify-center rounded-md font-semibold tabular-nums ring-1 ring-inset',
		size === 'lg' ? 'size-12 text-xl' : 'h-6 min-w-8 px-1.5 text-xs',
		TONE[gradeTone(grade)],
		className
	)}
	aria-label={grade ? `Grade ${grade}` : 'Not graded'}
>
	{grade ?? '–'}
</span>
