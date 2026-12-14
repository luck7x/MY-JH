import { describe, expect, it, vi } from 'vitest';
import { runOperatorChain } from '../../functions/utils/operator-runner.js';

describe('operator runner', () => {
    it('applies alternation regex include rules and a separate exclude rule', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#HK-01',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8389#US-01',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8390#JP-01',
        ];
        const result = await runOperatorChain(urls, [
            {
                type: 'filter',
                params: {
                    include: { enabled: true, rules: ['HK|US'] },
                    exclude: { enabled: true, rules: ['US'] },
                },
            },
        ]);

        expect(result).toHaveLength(1);
        expect(decodeURIComponent(result[0])).toContain('#HK-01');
    });

    it('runs script operators through the restricted DSL without dynamic code execution', async () => {
        const functionSpy = vi.spyOn(globalThis, 'Function').mockImplementation(() => {
            throw new Error('dynamic code execution disabled');
        });
        const urls = ['ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#HKNode'];

        try {
            const result = await runOperatorChain(
                urls,
                [
                    {
                        type: 'script',
                        params: {
                            dsl: [
                                { action: 'rename', template: '{name} Scripted' },
                                {
                                    action: 'filter',
                                    field: 'name',
                                    op: 'contains',
                                    value: 'HKNode',
                                },
                            ],
                        },
                    },
                ],
                { target: 'clash' }
            );

            expect(result).toHaveLength(1);
            expect(decodeURIComponent(result[0])).toContain('#HKNode Scripted');
            expect(functionSpy).not.toHaveBeenCalled();
        } finally {
            functionSpy.mockRestore();
        }
    });

    it('does not execute legacy script code when dynamic code execution is disabled', async () => {
        const functionSpy = vi.spyOn(globalThis, 'Function').mockImplementation(() => {
            throw new Error('dynamic code execution disabled');
        });
        const warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
        const urls = ['ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#HKNode'];

        try {
            const result = await runOperatorChain(
                urls,
                [
                    {
                        type: 'script',
                        params: {
                            code: 'return $proxies.map(p => ({ ...p, name: `${p.name} Scripted` }))',
                        },
                    },
                ],
                { target: 'clash' }
            );

            expect(result).toHaveLength(1);
            expect(decodeURIComponent(result[0])).toContain('#HKNode');
            expect(decodeURIComponent(result[0])).not.toContain('Scripted');
            expect(functionSpy).not.toHaveBeenCalled();
            expect(warnSpy).toHaveBeenCalledWith(
                '[Operator] Legacy script code is disabled; use params.dsl instead.'
            );
        } finally {
            functionSpy.mockRestore();
            warnSpy.mockRestore();
        }
    });

    it('passes regex capture groups to a template in the same rename operator', async () => {
        const urls = [
            `ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#${encodeURIComponent('[香港]-机场A-线路B')}`,
        ];
        const result = await runOperatorChain(urls, [
            {
                type: 'rename',
                params: {
                    regex: {
                        enabled: true,
                        rules: [
                            {
                                pattern: '\\[(.*?)\\]-(.*?)-(.*)$',
                                replacement: '',
                                flags: 'gi',
                            },
                        ],
                    },
                    template: {
                        enabled: true,
                        template: '{g1}|{g2}|{g3}',
                        indexScope: 'global',
                    },
                },
            },
        ]);

        expect(decodeURIComponent(result[0])).toContain('#香港|机场A|线路B');
    });

    it('preserves regex capture groups across sequential rename operators', async () => {
        const urls = [
            `ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#${encodeURIComponent('[香港]-机场A-线路B')}`,
        ];
        const result = await runOperatorChain(urls, [
            {
                type: 'rename',
                params: {
                    regex: {
                        enabled: true,
                        rules: [
                            {
                                pattern: '\\[(.*?)\\]-(.*?)-(.*)$',
                                replacement: '',
                                flags: 'gi',
                            },
                        ],
                    },
                },
            },
            {
                type: 'rename',
                params: {
                    template: {
                        enabled: true,
                        template: '{g1}|{g2}|{g3}',
                        indexScope: 'global',
                    },
                },
            },
        ]);

        expect(decodeURIComponent(result[0])).toContain('#香港|机场A|线路B');
    });

    it('deduplicates nodes with reordered query parameters', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?plugin=obfs%3Bhost%3Dtest.com&foo=bar#Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?foo=bar&plugin=obfs%3Bhost%3Dtest.com#Node2',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(1);
        expect(decodeURIComponent(result[0])).toContain('#Node1');
    });

    it('keeps different UUIDs as separate nodes', async () => {
        const urls = [
            'vless://11111111-1111-1111-1111-111111111111@example.com:443?type=ws&security=tls#A',
            'vless://22222222-2222-2222-2222-222222222222@example.com:443?security=tls&type=ws#B',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
    });

    it('deduplicates landing nodes by name only', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#🔗 落地-HK',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8389#🔗 落地-HK',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(1);
    });

    it('preserves raw percent-encoded credentials in dedup key', async () => {
        const urls = [
            'trojan://p%41ss@example.com:443?sni=a.com&type=tcp#Node1',
            'trojan://pAss@example.com:443?type=tcp&sni=a.com#Node2',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
        expect(result.some((u) => u.startsWith('trojan://p%41ss@'))).toBe(true);
    });

    it('does not merge accounts whose raw userinfo contains ?', async () => {
        const urls = [
            'trojan://p?x=1&y=2@example.com:443?sni=a.com#Node1',
            'trojan://p?y=2@example.com:443?sni=a.com&x=1#Node2',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
        expect(result.some((u) => u.startsWith('trojan://p?x=1&y=2@'))).toBe(true);
        expect(result.some((u) => u.startsWith('trojan://p?y=2@'))).toBe(true);
    });

    it('does not merge nodes with duplicate query keys', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?foo=1&foo=2&z=0#Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?z=0&foo=1&foo=2#Node2',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
    });

    it('does not merge nodes with percent-encoded duplicate key aliases', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?a=1&%61=2&z=0#Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?z=0&a=1&%61=2#Node2',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?x+y=1&x%20y=2&z=0#Node3',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?z=0&x+y=1&x%20y=2#Node4',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(4);
    });

    it('falls back to raw URL when query has empty keys', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?=value&foo=bar#Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?foo=bar&=value#Node2',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
    });

    it('falls back to raw URL when query has malformed encoding', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?foo=bar&%E0%A4%A=1#Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?%E0%A4%A=1&foo=bar#Node2',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
    });

    it('preserves landing-specific dedup behavior', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?foo=bar&baz=qux#🔗 落地-Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8389?baz=qux&foo=bar#🔗 落地-Node1',
            'ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388?foo=bar&baz=qux#RegularNode',
        ];
        const result = await runOperatorChain(urls, [{ type: 'dedup' }]);
        expect(result).toHaveLength(2);
        expect(result.some((u) => decodeURIComponent(u).includes('🔗 落地-Node1'))).toBe(true);
        expect(result.some((u) => decodeURIComponent(u).includes('RegularNode'))).toBe(true);
    });

    it('sorts nodes by custom group metadata', async () => {
        const urls = [
            'ss://YWVzLTEyOC1nY206cGFzcw@us.example.com:8388#USNode',
            'ss://YWVzLTEyOC1nY206cGFzcw@hk.example.com:8388#HKNode',
            'ss://YWVzLTEyOC1nY206cGFzcw@jp.example.com:8388#JPNode',
        ];

        const result = await runOperatorChain(
            urls,
            [
                {
                    type: 'sort',
                    params: {
                        keys: [{ key: 'group', order: 'asc' }],
                    },
                },
            ],
            {
                nodeMetadataByUrl: new Map([
                    [urls[0], { group: 'B-US' }],
                    [urls[1], { group: 'A-HK' }],
                    [urls[2], { group: 'C-JP' }],
                ]),
            }
        );

        expect(result.map((url) => decodeURIComponent(url))).toEqual([
            expect.stringContaining('#HKNode'),
            expect.stringContaining('#USNode'),
            expect.stringContaining('#JPNode'),
        ]);
    });
});
