<script lang="ts">
	import type { Snippet } from 'svelte';
	import * as Card from '$lib/components/ui/card';
	import PanelHead from '$lib/components/panel-head.svelte';
	import { cn } from '$lib/utils';

	interface Props {
		title: string;
		description?: string;
		class?: string;
		meta?: Snippet;
		children: Snippet;
		flush?: boolean;
	}

	let { title, description, class: className, meta, children, flush = false }: Props = $props();
</script>

<Card.Root class={cn('gap-0 overflow-hidden py-0', className)}>
	<PanelHead {title} {description}>
		{#if meta}{@render meta()}{/if}
	</PanelHead>
	<div class={flush ? '' : 'p-5'}>
		{@render children()}
	</div>
</Card.Root>
