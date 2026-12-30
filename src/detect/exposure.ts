import { readFileSync, statSync } from "node:fs";
import path from "node:path";
import { visibleFiles } from "../util/gitignore.js";
import { IGNORED_DIRS } from "../util/paths.js";

/**
 * Who can reach this system? Deployment files often say: a public load balancer, an ingress, an
 * internal-only listener, a VPN. These are hints for the threat model, not a verdict: the network
 * in front of a service is usually configured somewhere else.
 */
export interface ExposureHint {
  reach: "internet" | "internal";
  why: string;
  file: string;
  line: number;
}

const DEPLOY_FILE = /\.(tf|tfvars|ya?ml|toml|json|bicep|conf)$|(^|\/)(Caddyfile|CNAME)$/;
const SKIP = /(^|\/)(tests?|__tests__|fixtures?|examples?|testdata)\/|(^|\/)(package(-lock)?|composer|tsconfig[^/]*)\.json$|(^|\/)pnpm-lock\.yaml$/;

const BY_NAME: Array<[RegExp, string]> = [
  [/(^|\/)vercel\.json$/, "deploys to Vercel"],
  [/(^|\/)netlify\.toml$/, "deploys to Netlify"],
  [/(^|\/)CNAME$/, "has a GitHub Pages domain"],
];
/** [reach, reason, pattern, files it applies to] */
const BY_LINE: Array<[ExposureHint["reach"], string, RegExp, RegExp]> = [
  ["internal", "load balancer is internal", /^\s*internal\s*=\s*true\b/, /\.tf$/],
  ["internet", "load balancer is internet-facing", /^\s*internal\s*=\s*false\b/, /\.tf$/],
  [
    "internal",
    "load balancer annotation is internal",
    /load-balancer-(scheme|internal)["']?\s*:\s*["']?(internal|true)\b|load-balancer-type["']?\s*:\s*["']?Internal\b|ingress\.class["']?\s*:\s*["']?[\w-]*internal/i,
    /\.ya?ml$/,
  ],
  ["internet", "load balancer annotation is internet-facing", /scheme["']?\s*:\s*["']?internet-facing\b/i, /\.(ya?ml|json)$/],
  ["internet", "Kubernetes Ingress", /^\s*kind:\s*Ingress\s*$/, /\.ya?ml$/],
  ["internet", "service of type LoadBalancer", /^\s*type:\s*LoadBalancer\s*$/, /\.ya?ml$/],
  ["internet", "Cloud Run allows all traffic", /INGRESS_TRAFFIC_ALL\b|run\.googleapis\.com\/ingress["']?\s*:\s*["']?all\b/, /\.(tf|ya?ml)$/],
  ["internal", "Cloud Run takes internal traffic only", /INGRESS_TRAFFIC_INTERNAL|run\.googleapis\.com\/ingress["']?\s*:\s*["']?internal/, /\.(tf|ya?ml)$/],
  ["internet", "CDN in front of the service", /resource\s+"(aws_cloudfront_distribution|azurerm_cdn_frontdoor_\w+|google_compute_global_forwarding_rule)"/, /\.tf$/],
  ["internet", "public API gateway", /resource\s+"(aws_apigatewayv2_api|aws_api_gateway_rest_api|aws_lambda_function_url)"/, /\.tf$/],
  ["internal", "private API gateway endpoint", /types\s*=\s*\[\s*"PRIVATE"/, /\.tf$/],
  [
    "internal",
    "VPN is part of the deployment",
    /resource\s+"(aws_ec2_client_vpn_endpoint|aws_vpn_connection|azurerm_vpn_gateway|google_compute_vpn_tunnel)"|\bimage:\s*["']?[\w./-]*(tailscale|wireguard|openvpn)/i,
    /\.(tf|ya?ml)$/,
  ],
  ["internal", "access proxy in front (identity-aware proxy or zero trust)", /resource\s+"(google_iap_\w+|cloudflare_(zero_trust_)?access_application)"/, /\.tf$/],
  ["internet", "public hostname through a Cloudflare Tunnel", /resource\s+"cloudflare_(zero_trust_)?tunnel(_cloudflared)?_config"/, /\.tf$/],
  ["internet", "DNS record for the service", /resource\s+"(cloudflare_(dns_)?record|aws_route53_record|google_dns_record_set|azurerm_dns_\w+_record)"/, /\.tf$/],
  ["internet", "machine has a public IP address", /^\s*associate_public_ip_address\s*=\s*true\b|resource\s+"(aws_eip|azurerm_public_ip)"/, /\.tf$/],
  ["internet", "Fly.io public HTTP service", /^\s*\[(\[services\]|http_service)\]/, /(^|\/)fly\.toml$/],
];

export function exposureHints(root: string, max = 12): ExposureHint[] {
  const files = (visibleFiles(root) ?? []).filter((f) => !SKIP.test(f) && !f.split("/").some((d) => IGNORED_DIRS.has(d)));
  const out: ExposureHint[] = [];
  const seen = new Set<string>();
  const add = (h: ExposureHint) => {
    const key = `${h.reach}|${h.why}`;
    if (!seen.has(key)) out.push(h);
    seen.add(key);
  };
  for (const file of files) {
    const named = BY_NAME.find(([re]) => re.test(file));
    if (named) add({ reach: "internet", why: named[1], file, line: 1 });
    const rules = DEPLOY_FILE.test(file) ? BY_LINE.filter(([, , , f]) => f.test(file)) : [];
    if (!rules.length) continue;
    let text: string;
    try {
      const abs = path.join(root, file);
      if (statSync(abs).size > 512 * 1024) continue;
      text = readFileSync(abs, "utf8");
    } catch {
      continue;
    }
    text.split("\n").forEach((l, i) => {
      if (/^\s*(#|\/\/)/.test(l)) return;
      for (const [reach, why, re] of rules) if (re.test(l)) add({ reach, why, file, line: i + 1 });
    });
  }
  return out.slice(0, max);
}

/** One clear direction, or null. Any public route makes the system public. */
export function exposureFromHints(hints: ExposureHint[]): "internet" | "internal" | null {
  if (hints.some((h) => h.reach === "internet")) return "internet";
  return hints.length ? "internal" : null;
}

export const hintText = (h: ExposureHint) => `${h.reach === "internet" ? "public" : "internal"}: ${h.why} (${h.file}:${h.line})`;
