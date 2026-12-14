import { describe, expect, it } from 'vitest';
import {
    extractNodeRegion,
    getRegionEmoji,
    parseNodeInfo,
} from '../../functions/modules/utils/geo-utils.js';
import { addFlagEmoji } from '../../functions/utils/node-utils.js';

function ss(name) {
    return `ss://YWVzLTI1Ni1nY206cGFzcw@example.com:443#${encodeURIComponent(name)}`;
}

function flagName(link) {
    return decodeURIComponent(link.split('#').pop());
}

describe('parseNodeInfo Taiwan region detection', () => {
    it('VLESS with TW flag: region Taiwan, display CN', () => {
        const url =
            'vless://00000000-0000-4000-8000-000000000001@example.com:443?encryption=none&security=tls#' +
            encodeURIComponent('🇹🇼 Node-01');
        const info = parseNodeInfo(url);
        expect(info.region).toBe('台湾');
        expect(info.name).toBe('🇨🇳 Node-01');
        expect(info.protocol).toBe('vless');
    });

    it('VMess config.ps with TW flag: region Taiwan, display TW (protocol replaces name)', () => {
        const config = {
            v: '2',
            ps: '🇹🇼 VMess-01',
            add: 'example.com',
            port: '443',
            id: '00000000-0000-4000-8000-000000000001',
            aid: '0',
            net: 'tcp',
            type: 'none',
            tls: 'tls',
        };
        const b64 = btoa(unescape(encodeURIComponent(JSON.stringify(config))));
        const url = 'vmess://' + b64;
        const info = parseNodeInfo(url);
        expect(info.region).toBe('台湾');
        expect(info.name).toBe('🇹🇼 VMess-01');
        expect(info.protocol).toBe('vmess');
    });

    it('SSR remarks with TW flag: region Taiwan, display TW (protocol replaces name)', () => {
        const remarksB64 = btoa(unescape(encodeURIComponent('🇹🇼 SSR-01')));
        const payload = 'example.com:443:origin:aes-256-cfb:plain:cGFzcw/?remarks=' + remarksB64;
        const ssrB64 = btoa(unescape(encodeURIComponent(payload)));
        const url = 'ssr://' + ssrB64;
        const info = parseNodeInfo(url);
        expect(info.region).toBe('台湾');
        expect(info.name).toBe('🇹🇼 SSR-01');
        expect(info.protocol).toBe('ssr');
    });

    it('VMess with JP flag: region Japan, not Other', () => {
        const config = {
            v: '2',
            ps: '🇯🇵 Tokyo-01',
            add: 'example.com',
            port: '443',
            id: '00000000-0000-4000-8000-000000000001',
            aid: '0',
            net: 'tcp',
        };
        const b64 = btoa(unescape(encodeURIComponent(JSON.stringify(config))));
        const info = parseNodeInfo('vmess://' + b64);
        expect(info.region).toBe('日本');
        expect(info.name).toBe('🇯🇵 Tokyo-01');
    });

    it('SSR with HK flag: region HK, not Other', () => {
        const remarksB64 = btoa(unescape(encodeURIComponent('🇭🇰 HK-01')));
        const payload = 'example.com:443:origin:aes-256-cfb:plain:cGFzcw/?remarks=' + remarksB64;
        const ssrB64 = btoa(unescape(encodeURIComponent(payload)));
        const info = parseNodeInfo('ssr://' + ssrB64);
        expect(info.region).toBe('香港');
        expect(info.name).toBe('🇭🇰 HK-01');
    });

    it('HK flag wins over Canada text', () => {
        const url = 'vless://u@h:443#' + encodeURIComponent('🇭🇰 Canada-01');
        const info = parseNodeInfo(url);
        expect(info.region).toBe('香港');
        expect(info.name).toBe('🇭🇰 Canada-01');
    });

    it('CN flag with explicit Taiwan text: region Taiwan', () => {
        const url = 'trojan://pass@h:443#' + encodeURIComponent('🇨🇳 [TEST] 台湾-01');
        const info = parseNodeInfo(url);
        expect(info.region).toBe('台湾');
        expect(info.name).toBe('🇨🇳 [TEST] 台湾-01');
    });
});

describe('region flags', () => {
    it('识别澳门和朝鲜，台湾继续用中国国旗', () => {
        expect(extractNodeRegion('澳门 Debee-Po0')).toBe('澳门');
        expect(extractNodeRegion('澳门-Debee(Z)')).toBe('澳门');
        expect(extractNodeRegion('Macao CTM')).toBe('澳门');
        expect(getRegionEmoji('澳门')).toBe('🇲🇴');

        expect(extractNodeRegion('朝鲜 Debee-Po0')).toBe('朝鲜');
        expect(extractNodeRegion('朝鲜-Debee(Z)')).toBe('朝鲜');
        expect(extractNodeRegion('North Korea 1')).toBe('朝鲜');
        expect(getRegionEmoji('朝鲜')).toBe('🇰🇵');

        expect(extractNodeRegion('韩国 Legend')).toBe('韩国');
        expect(extractNodeRegion('台湾 BestVM-Po0')).toBe('台湾');
        expect(getRegionEmoji('台湾')).toBe('🇨🇳');
        expect(getRegionEmoji('中国')).toBe('🇨🇳');
        expect(extractNodeRegion('中国香港 HKT')).toBe('香港');
        expect(getRegionEmoji('保加利亚')).toBe('🇧🇬');
    });

    it('已有地球或国旗时不再重复补', () => {
        const macau = flagName(addFlagEmoji(ss('澳门 Debee-Po0')));
        expect(macau.startsWith('🇲🇴 ')).toBe(true);
        expect(macau.match(/🇲🇴/g)).toHaveLength(1);
        expect(flagName(addFlagEmoji(ss(macau))).match(/🇲🇴/g)).toHaveLength(1);

        const korea = flagName(addFlagEmoji(ss('朝鲜 Debee-Po0')));
        expect(korea.startsWith('🇰🇵 ')).toBe(true);

        const taiwan = flagName(addFlagEmoji(ss('台湾 BestVM')));
        expect(taiwan.startsWith('🇨🇳 ')).toBe(true);
        expect(taiwan.includes('🇹🇼')).toBe(false);

        const doubled = flagName(addFlagEmoji(ss('🌍 神秘节点')));
        expect(doubled.match(/🌍/g)).toHaveLength(1);
    });
});
