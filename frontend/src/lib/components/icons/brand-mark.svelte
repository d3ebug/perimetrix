<script lang="ts">
	import { cn } from '$lib/utils';

	let { class: className = '' }: { class?: string } = $props();
</script>

<!-- PERIMETRIX mark: a guarded perimeter around one asset -->
<svg viewBox="0 0 32 32" class={cn('size-6 shrink-0', className)} aria-hidden="true">
	<rect width="32" height="32" rx="7" fill="var(--primary)" />
	<path
		d="M8 12.5V8h4.5M19.5 8H24v4.5M24 19.5V24h-4.5M12.5 24H8v-4.5"
		fill="none"
		stroke="var(--primary-foreground)"
		stroke-width="2.6"
		stroke-linecap="round"
		stroke-linejoin="round"
	/>
	<path d="M16 11.5 20.5 16 16 20.5 11.5 16Z" fill="var(--primary-foreground)" />
</svg>
