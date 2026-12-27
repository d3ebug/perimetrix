import { describe, expect, it } from 'vitest';
import { STORAGE_KEYS, migrateLegacyKeys } from './storage-keys';

function memory(entries: Record<string, string> = {}): Storage {
	const data = new Map(Object.entries(entries));
	return {
		get length() {
			return data.size;
		},
		clear: () => data.clear(),
		getItem: (key) => data.get(key) ?? null,
		key: (index) => [...data.keys()][index] ?? null,
		removeItem: (key) => void data.delete(key),
		setItem: (key, value) => void data.set(key, String(value))
	};
}

describe('storage keys', () => {
	it('names every prefixed key under perimetrix', () => {
		for (const key of Object.values(STORAGE_KEYS)) expect(key.startsWith('rengine:')).toBe(false);
	});

	it('moves a value saved under the old prefix to its new key', () => {
		const store = memory({ 'rengine:vulns:density': 'compact' });
		migrateLegacyKeys(store);
		expect(store.getItem(STORAGE_KEYS.vulnsDensity)).toBe('compact');
		expect(store.getItem('rengine:vulns:density')).toBeNull();
	});

	it('keeps a value already saved under the new key', () => {
		const store = memory({
			'rengine:vulns:density': 'compact',
			[STORAGE_KEYS.vulnsDensity]: 'comfortable'
		});
		migrateLegacyKeys(store);
		expect(store.getItem(STORAGE_KEYS.vulnsDensity)).toBe('comfortable');
		expect(store.getItem('rengine:vulns:density')).toBeNull();
	});

	it('leaves keys without a prefix alone', () => {
		const store = memory({ activeProjectSlug: 'acme' });
		migrateLegacyKeys(store);
		expect(store.getItem('activeProjectSlug')).toBe('acme');
	});
});
