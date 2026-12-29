import { describe, expect, test } from "bun:test";
import type { Permission } from "$lib/types";
import { readablePermissionConfig } from "./permissions";

function allowedKinds(config: Record<string, unknown>): Permission {
    return { identifier: "allowed_kinds", config } as unknown as Permission;
}

describe("readablePermissionConfig", () => {
    test("lists allowed kinds", () => {
        expect(
            readablePermissionConfig(allowedKinds({ allowed_kinds: [1, 7] })),
        ).toEqual(["Allowed_kinds: 1, 7"]);
        expect(
            readablePermissionConfig(allowedKinds({ allowed_kinds: null })),
        ).toEqual(["Allowed_kinds: All kinds allowed"]);
    });

    test("says when an app cannot read private messages", () => {
        expect(
            readablePermissionConfig(
                allowedKinds({ allowed_kinds: [13, 1111], deny_decrypt: true }),
            ),
        ).toEqual(["Allowed_kinds: 13, 1111", "Cannot read private messages"]);
    });

    test("omits a decryption limit that is off", () => {
        expect(
            readablePermissionConfig(
                allowedKinds({ allowed_kinds: null, deny_decrypt: false }),
            ),
        ).toEqual(["Allowed_kinds: All kinds allowed"]);
    });
});
