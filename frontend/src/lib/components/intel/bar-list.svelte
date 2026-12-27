<script lang="ts">
	import type { IntelCount } from '$lib/types/intel';
	import { formatCount } from '$lib/utilities/numbers';
	import { cn } from '$lib/utils';

	interface Props {
		items: IntelCount[];
		limit?: number;
		barClass?: string;
		active?: string | null;
		onPick?: (key: string) => void;
	}

	let { items, limit = 8, barClass = 'bg-primary/70', active = null, onPick }: Props = $props();

	let shown = $derived(items.slice(0, limit));
	let max = $derived(Math.max(1, ...shown.map((i) => i.count)));
</script>

<ul class="flex flex-col gap-1.5">
	{#each shown as item (item.key)}
		<li>
			<button
				type="button"
				disabled={!onPick}
				onclick={() => onPick?.(item.key)}
				class={cn(
					'group flex w-full items-center gap-3 rounded-md px-1.5 py-1 text-start text-sm',
					onPick && 'hover:bg-accent/60',
					active === item.key && 'bg-accent'
				)}
			>
				<span class="w-36 shrink-0 truncate">{item.label}</span>
				<span class="relative h-2 flex-1 overflow-hidden rounded-full bg-muted">
					<span
						class={cn('absolute inset-y-0 start-0 rounded-full', barClass)}
						style="width: {Math.max(4, (item.count / max) * 100)}%"
					></span>
				</span>
				<span class="w-12 shrink-0 text-end text-xs text-muted-foreground tabular-nums">
					{formatCount(item.count)}
				</span>
			</button>
		</li>
	{/each}
</ul>
