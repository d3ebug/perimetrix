<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { IconComponent } from '$lib/config/icons';
	import EmptyState from '$lib/components/empty-state.svelte';
	import { Skeleton } from '$lib/components/ui/skeleton';

	interface Props {
		loading: boolean;
		error: string | null;
		covered: boolean | undefined;
		icon: IconComponent;
		emptyTitle: string;
		emptyDescription: string;
		children: Snippet;
	}

	let { loading, error, covered, icon, emptyTitle, emptyDescription, children }: Props = $props();

	const TILES = 4;
</script>

{#if error}
	<EmptyState {icon} title="Not loaded" description={error} />
{:else if covered === undefined && loading}
	<div class="flex flex-col gap-4">
		<div class="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
			{#each { length: TILES } as _, i (i)}
				<Skeleton class="h-28 rounded-xl" />
			{/each}
		</div>
		<Skeleton class="h-72 rounded-xl" />
	</div>
{:else if !covered}
	<EmptyState {icon} title={emptyTitle} description={emptyDescription} />
{:else}
	{@render children()}
{/if}
