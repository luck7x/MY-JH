// expiry-cache-regression v3
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const createAdapter = vi.fn();
const getStorageType = vi.fn();
const resolveCalls = [];

vi.mock('../../functions/storage-adapter.js', () => ({
    StorageFactory: {
        createAdapter: (...args) => createAdapter(...args),
        getStorageType: (...args) => getStorageType(...args),
        resolveKV: (env) => env?.MISUB_KV || null,
    },
    STORAGE_TYPES: { KV: 'kv', D1: 'd1' },
}));

// Spy only: records calls and delegates to the real cache manager.
vi.mock('../../functions/modules/subscription/cache-manager.js', async (importOriginal) => {
    const actual = await importOriginal();
    return {
        ...actual,
        resolveNodeListWithCache: (args) => {
            resolveCalls.push(args?.cacheKey);
            return actual.resolveNodeListWithCache(args);
        },
    };
});

// Synthetic test data only (fake UUID, example.test hosts).
const ALICE_SECRET = '11111111-1111-4111-8111-111111111111';
const OLD_CACHE_NODES =
    [1, 2, 3]
        .map(
            (i) =>
                'vless://' +
                ALICE_SECRET +
                '@old' +
                i +
                '.example.test:443?encryption=none&security=tls#old-cached-' +
                i
        )
        .join('\n') + '\n';
const LIVE_NODE = 'trojan://bob-live@live.example.test:443#live';
const PAST = '2020-01-01T00:00:00.000Z';
const FUTURE = '2099-01-01T00:00:00.000Z';
// Real stale window: FRESH_TTL (3 min) < age < STALE_TTL (1 h). Older than MAX_AGE is a miss.
const STALE_AGE_MS = 10 * 60 * 1000;
const PAST_USERINFO =
    'upload=0; download=0; total=0; expire=' + Math.floor(Date.parse(PAST) / 1000);
const EXTERNAL_SETTINGS = {
    subconverter: { engineMode: 'external', defaultBackend: 'sub.example' },
};

function createStorageAdapter({ settings = {}, subscriptions = [], profiles = [] } = {}) {
    const store = new Map([
        ['worker_settings_v1', settings],
        ['misub_subscriptions_v1', subscriptions],
        ['misub_profiles_v1', profiles],
    ]);
    return {
        store,
        get: vi.fn(async (key) => (store.has(key) ? store.get(key) : null)),
        put: vi.fn(async (key, value) => {
            store.set(key, value);
            return true;
        }),
        getAllSubscriptions: vi.fn(async () => subscriptions),
        getAllProfiles: vi.fn(async () => profiles),
        getSubscriptionsByIds: vi.fn(async (ids) =>
            subscriptions.filter((item) => ids.includes(item.id))
        ),
    };
}

// Header lines produced by the aggregate cache layer (HIT / REFRESHING / MISS).
function cacheStatusLines(response) {
    return [...response.headers.entries()]
        .map(([key, value]) => key + ': ' + value)
        .filter((line) => /\b(hit|refreshing|miss)\b/i.test(line));
}

const decodeBase64 = (text) => Buffer.from(text.trim(), 'base64').toString('utf8');

async function runCase({ expiresAt, query, cacheAgeMs, settings = {} }) {
    const { generateCacheKey } = await import('../../functions/services/node-cache-service.js');
    const cacheKey = generateCacheKey('profile', 'profile-a');
    const adapter = createStorageAdapter({
        settings: {
            mytoken: 'stable-token',
            profileToken: 'stable-token',
            enableFlagEmoji: false,
            enableTrafficNode: false,
            ...settings,
        },
        subscriptions: [
            { id: 'sub-a', name: 'Airport A', url: 'https://airport.example/sub', enabled: true },
        ],
        profiles: [
            {
                id: 'profile-a',
                name: 'Profile A',
                enabled: true,
                expiresAt,
                subscriptions: ['sub-a'],
                manualNodes: [],
            },
        ],
    });
    adapter.store.set(cacheKey, {
        nodes: OLD_CACHE_NODES,
        timestamp: Date.now() - cacheAgeMs,
        nodeCount: 3,
        sources: ['Airport A'],
    });
    createAdapter.mockReturnValue(adapter);
    const fetchMock = vi.fn(async () => new Response(LIVE_NODE, { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});

    const waitUntilPromises = [];
    const { handleMisubRequest } =
        await import('../../functions/modules/subscription/main-handler.js');
    const response = await handleMisubRequest({
        request: new Request('https://misub.example/stable-token/profile-a?' + query, {
            headers: { 'User-Agent': 'ClashMeta' },
        }),
        env: {},
        waitUntil: (promise) => waitUntilPromises.push(promise),
    });
    const text = await response.text();
    await Promise.allSettled(waitUntilPromises);
    const airportFetches = fetchMock.mock.calls.filter(([req]) =>
        String(typeof req === 'string' ? req : req?.url).includes('airport.example')
    );
    return { response, text, cacheKey, adapter, airportFetches };
}

describe('expired profile aggregate cache regression', () => {
    beforeEach(() => {
        vi.resetModules();
        vi.clearAllMocks();
        resolveCalls.length = 0;
        getStorageType.mockResolvedValue('kv');
    });

    afterEach(() => {
        vi.unstubAllGlobals();
        vi.restoreAllMocks();
    });

    it.each([
        ['clash builtin', 'target=clash&builtin=true', 0, /^builtin-clash$/, 'proxies:', true],
        [
            'clash builtin',
            'target=clash&builtin=true',
            STALE_AGE_MS,
            /^builtin-clash$/,
            'proxies:',
            true,
        ],
        [
            'singbox builtin',
            'target=singbox&builtin=true',
            0,
            /^builtin-sing-?box$/,
            '127.0.0.1',
            true,
        ],
        ['base64', 'target=base64', 0, null, '127.0.0.1:443', false],
        ['nodes', 'target=nodes', STALE_AGE_MS, /^node-export-plain$/, '127.0.0.1:443', true],
    ])(
        'expired profile %s (%s) ignores old cache aged %i ms',
        async (_label, query, cacheAgeMs, modePattern, expectedText, expectUserinfo) => {
            const { response, text, cacheKey, adapter, airportFetches } = await runCase({
                expiresAt: PAST,
                query,
                cacheAgeMs,
            });
            const output = query === 'target=base64' ? decodeBase64(text) : text;

            expect(response.status).toBe(200);
            expect(output).not.toContain(ALICE_SECRET);
            expect(output).not.toContain('old1.example.test');
            expect(output).toContain(expectedText);
            expect(resolveCalls).toEqual([]);
            expect(airportFetches).toHaveLength(0);
            expect(adapter.store.get(cacheKey).nodes).toBe(OLD_CACHE_NODES);
            expect(cacheStatusLines(response)).toEqual([]);
            if (modePattern) {
                expect(response.headers.get('X-MiSub-Mode')).toMatch(modePattern);
            }
            if (expectUserinfo) {
                expect(response.headers.get('Subscription-Userinfo')).toBe(PAST_USERINFO);
            }
        }
    );

    // External engine only builds a 302 Location; the backend is never fetched here.
    it('expired profile external clash redirect does not read or refresh old cache', async () => {
        const { response, text, cacheKey, adapter, airportFetches } = await runCase({
            expiresAt: PAST,
            query: 'target=clash',
            cacheAgeMs: 0,
            settings: EXTERNAL_SETTINGS,
        });
        const location = response.headers.get('Location') || '';

        expect(response.status).toBe(302);
        expect(response.headers.get('X-MiSub-Mode')).toBe('external-redirect-v2');
        expect(location).not.toContain(ALICE_SECRET);
        expect(location).not.toContain('old1.example.test');
        expect(text).not.toContain(ALICE_SECRET);
        expect(resolveCalls).toEqual([]);
        expect(airportFetches).toHaveLength(0);
        expect(adapter.store.get(cacheKey).nodes).toBe(OLD_CACHE_NODES);
    });

    it('unexpired profile still serves the fresh aggregate cache with a HIT', async () => {
        const { response, text, cacheKey, airportFetches } = await runCase({
            expiresAt: FUTURE,
            query: 'target=base64',
            cacheAgeMs: 0,
        });

        expect(response.status).toBe(200);
        expect(resolveCalls).toContain(cacheKey);
        expect(decodeBase64(text)).toContain('old1.example.test');
        expect(cacheStatusLines(response).some((line) => /\bhit\b/i.test(line))).toBe(true);
        expect(airportFetches).toHaveLength(0);
    });

    it('unexpired profile with stale cache keeps the background refresh', async () => {
        const { response, text, cacheKey, airportFetches } = await runCase({
            expiresAt: FUTURE,
            query: 'target=base64',
            cacheAgeMs: STALE_AGE_MS,
        });

        expect(response.status).toBe(200);
        expect(resolveCalls).toContain(cacheKey);
        expect(decodeBase64(text)).toContain('old1.example.test');
        expect(cacheStatusLines(response).some((line) => /\brefreshing\b/i.test(line))).toBe(true);
        expect(airportFetches.length).toBeGreaterThan(0);
    });

    it('stale fixture age is inside the real stale window', async () => {
        const { getCacheConfig } = await import('../../functions/services/node-cache-service.js');
        const cfg = getCacheConfig();

        expect(STALE_AGE_MS).toBeGreaterThan(cfg.FRESH_TTL);
        expect(STALE_AGE_MS).toBeLessThan(cfg.STALE_TTL);
    });

    it('exposes read-only expiresAt and excludeTraffic in external API mappers', async () => {
        const mappers = await import('../../functions/modules/external-api-mappers.js');

        expect(mappers.toExternalProfile({ id: 'p', expiresAt: FUTURE }).expiresAt).toBe(FUTURE);
        expect(mappers.toExternalProfile({ id: 'p' }).expiresAt).toBeNull();
        expect(
            mappers.toExternalSubscription({ id: 's', excludeTraffic: true }).excludeTraffic
        ).toBe(true);
        expect(mappers.toExternalSubscription({ id: 's' }).excludeTraffic).toBe(false);
    });
});
