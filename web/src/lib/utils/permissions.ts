import type {
    AllowedKindsConfig,
    ContentFilterConfig,
    Permission,
} from "$lib/types";
import { capitalize } from "./strings";

export function readablePermissionConfig(permission: Permission): string[] {
    switch (permission.identifier) {
        case "allowed_kinds":
            return Object.entries(
                permission.config as AllowedKindsConfig & {
                    deny_decrypt?: boolean;
                },
            ).flatMap(([key, value]) => {
                if (key === "deny_decrypt") {
                    return value ? ["Cannot read private messages"] : [];
                }
                if (value === null) {
                    return [`${capitalize(key)}: All kinds allowed`];
                }
                return [`${capitalize(key)}: ${(value as number[]).join(", ")}`];
            });
        case "content_filter":
            return [
                `Blocked words: ${(permission.config as ContentFilterConfig).blocked_words?.join(", ")}`,
            ];
        default:
            return ["No configuration required"];
    }
}
