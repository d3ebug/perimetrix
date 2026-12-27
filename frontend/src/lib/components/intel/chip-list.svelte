<script lang="ts">
	interface Props {
		values: string[];
		limit?: number;
		mono?: boolean;
	}

	let { values, limit = 3, mono = true }: Props = $props();

	let shown = $derived(values.slice(0, limit));
	let rest = $derived(values.length - shown.length);
</script>

<span class="flex flex-wrap items-center gap-1">
	{#each shown as value (value)}
		<span
			class="max-w-64 truncate rounded bg-muted px-1.5 py-0.5 text-xs {mono ? 'font-mono' : ''}"
			title={value}>{value}</span
		>
	{/each}
	{#if rest > 0}
		<span class="text-xs text-muted-foreground tabular-nums">+{rest}</span>
	{/if}
</span>
