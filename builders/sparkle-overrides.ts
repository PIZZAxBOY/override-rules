import { COUNTRY_KEYS } from "../data/countries";
import { countryGroupName, PROXY_GROUPS } from "../data/group-names";
import { ICONS } from "../data/icons";
import type { ProxyGroup, ProxyNode, SelectProxyGroup } from "../types/proxy";

const DHL_NODE = "🇺🇸美国洛杉矶08-0.1倍";

export function buildSparkleOverrides(
	nodes: ProxyNode[],
	groups: ProxyGroup[],
	hasTailscale: boolean
) {
	const usGroup = countryGroupName(COUNTRY_KEYS.unitedStates);
	const fallback = groups.some(({ name }) => name === usGroup) ? usGroup : PROXY_GROUPS.SELECT;
	const dhlTarget = nodes.some(({ name }) => name === DHL_NODE) ? DHL_NODE : fallback;
	const tailscaleFallbackRules = hasTailscale
		? []
		: [
				"IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
				"IP-CIDR,fd7a:115c:a1e0::/48,DIRECT,no-resolve",
				"DOMAIN-SUFFIX,ts.net,DIRECT",
			];
	const antigravity: SelectProxyGroup = {
		name: PROXY_GROUPS.ANTIGRAVITY_CLI,
		icon: ICONS.antigravityCli,
		type: "select",
		"include-all-proxies": true,
		filter: "🇺🇸|美国",
	};

	// Sparkle 的 +rules 会插到最前面，因此后应用的进程规则排在另一份 YAML 之前。
	const rules = [
		String.raw`PROCESS-NAME-REGEX,^(agy|antigravity)(\.[0-9]+\.old)?$,${antigravity.name}`,
		`DOMAIN-SUFFIX,developer.dhl.com,${dhlTarget}`,
		"AND,((NETWORK,tcp),(DST-PORT,7844),(DOMAIN-SUFFIX,argotunnel.com)),DIRECT",
		"AND,((NETWORK,tcp),(DST-PORT,7844),(IP-CIDR,198.41.192.0/24,no-resolve)),DIRECT",
		"AND,((NETWORK,tcp),(DST-PORT,7844),(IP-CIDR,198.41.200.0/24,no-resolve)),DIRECT",
		"DOMAIN-SUFFIX,factory.ai,DIRECT",
		"DOMAIN-SUFFIX,sz-jyhc.com,DIRECT",
		"DOMAIN-SUFFIX,new-erp.sz-jyhc.com,DIRECT",
		"DOMAIN,oms.shipout.com,DIRECT",
		"PROCESS-NAME-REGEX,(?i)qbittorrent,DIRECT",
		"PROCESS-NAME-REGEX,(?i)(tailscale|ipnextension),DIRECT",
		"DOMAIN-SUFFIX,tailscale.com,DIRECT",
		"DOMAIN-SUFFIX,tailscale.io,DIRECT",
		"AND,((NETWORK,UDP),(DST-PORT,3478)),DIRECT",
		"AND,((NETWORK,UDP),(SRC-PORT,41641)),DIRECT",
		...tailscaleFallbackRules,
		"PROCESS-NAME,com.oplus.nas,REJECT",
	];

	return { group: antigravity, rules };
}
