import { untrack } from 'svelte';
import type { IntelScope } from '$lib/api/intel';

/** Loads one intel view and reloads it when the scope changes. */
export function useIntel<T>(scope: () => IntelScope, fetcher: (s: IntelScope) => Promise<T>) {
	let data = $state<T | null>(null);
	let loading = $state(false);
	let error = $state<string | null>(null);
	let seq = 0;

	async function load(s: IntelScope) {
		const mine = ++seq;
		loading = true;
		error = null;
		try {
			const result = await fetcher(s);
			if (mine === seq) data = result;
		} catch (e) {
			if (mine === seq) error = e instanceof Error ? e.message : 'Not loaded';
		} finally {
			if (mine === seq) loading = false;
		}
	}

	$effect(() => {
		const s = scope();
		if (!s.projectId) return;
		untrack(() => void load(s));
	});

	return {
		get data() {
			return data;
		},
		get loading() {
			return loading;
		},
		get error() {
			return error;
		},
		reload: () => load(scope())
	};
}
