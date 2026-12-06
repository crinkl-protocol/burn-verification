import { type GmvPriceAggregateRegistryViewV1, type VerifiedGmvPriceAggregateV1 } from "./priceAggregateV1.js";
export interface AuthenticatedGmvHistoricalPriceCommitteeV1 {
    readonly registry: GmvPriceAggregateRegistryViewV1;
    readonly registrySnapshot: unknown;
    readonly assignment: {
        readonly assignmentId: string;
        readonly assignmentHash: string;
        readonly selectedValidatorIds: readonly string[];
        readonly signedAtUnixMs: number;
    };
}
export declare class GmvHistoricalPriceErrorV1 extends Error {
    readonly reason: string;
    readonly code = "GMV_HISTORICAL_PRICE_INVALID";
    constructor(reason: string);
}
export interface GmvHistoricalPriceSelectionV1 {
    readonly rule: "GMV_DAY_OR_PREVIOUS_DAY_V1";
    readonly gmvWindowDay: number;
    readonly priceWindowDay: number;
    readonly registryNetworkId: string;
    readonly aggregateArtifactContentHash: string;
    readonly aggregateHash: string;
    /** A bounded lookup observation, not a proof of global price absence. */
    readonly primaryLookup: {
        readonly status: "AVAILABLE" | "UNAVAILABLE";
        readonly observedAt: string;
        readonly reason: "DIRECT_PRICE" | "NOT_FOUND" | "TRANSPORT_UNAVAILABLE";
    };
}
export interface VerifyGmvHistoricalPriceInputV1 {
    readonly aggregate: unknown;
    readonly observationSet: unknown;
    readonly committeeSelectionEvidence: unknown;
    readonly committeeSelectionEvidenceHash: string;
    /** Pinned-root authenticated historical registry and original assignment. */
    readonly authenticatedCommittee: AuthenticatedGmvHistoricalPriceCommitteeV1;
    readonly priceSelection: unknown;
    /**
     * Context bound by the accepted profile and candidate/GMV-day artifact pin.
     * Wrappers enforce pin immutability and authenticate the network root.
     * The chain-price network and validator-registry network have distinct pins.
     */
    readonly expected: {
        readonly gmvWindowDay: number;
        readonly priceNetworkId: string;
        readonly registryNetworkId: string;
        readonly source: unknown;
        readonly aggregationPolicyHash: string;
        /** Complete independently accepted legacy formation policy; its hash is opaque. */
        readonly aggregationPolicy: {
            readonly aggregationPolicyHash: string;
            readonly maximumPublicationDelaySeconds: number;
            readonly minimumPoolTvlMicroUsd: string;
            readonly minimumSamplesPerContributor: number;
            readonly toleranceBps: number;
        };
        readonly aggregateArtifactContentHash: string;
        readonly aggregateHash: string;
        readonly priceMicroUsdPerToken: number;
    };
}
export interface VerifiedGmvHistoricalPriceV1 extends VerifiedGmvPriceAggregateV1 {
    readonly fixingWindowDay: number;
    readonly priceSelection: GmvHistoricalPriceSelectionV1;
    readonly originalStatementHash: string;
    readonly committeeSelectionEvidenceHash: string;
}
/** Furthest back (in whole UTC days) a burn may reach for a committee price when the GMV day has none. */
export declare const MAX_GMV_PRICE_FALLBACK_LOOKBACK_DAYS = 7;
/**
 * D#2795 authenticated absence. A fixing can only be published inside its own UTC day (the verifier rejects a
 * wrong-day publication), so once a day has ended with no fixing, that absence is permanent. These are the ended
 * days with no stored fixing on solana-devnet as read from the public price-fixing endpoint on 2026-12-06
 * (HTTP 404 for exactly these days in 20721..20792). They ship in the reviewed, hash-pinned verifier, so every
 * verifier sees the same set. A fallback further than one day back is accepted only when the GMV day and every day
 * between it and the chosen fixing are listed here, so a non-nearest choice cannot be accepted. Days after
 * GMV_PRICE_ABSENCE_AS_OF_DAY_V1 are not covered: only the legacy one-day fallback exists for them.
 */
export declare const GMV_PRICE_ABSENCE_AS_OF_DAY_V1 = 20792;
export declare const GMV_PRICE_KNOWN_ABSENT_DAYS_V1: ReadonlySet<number>;
export declare function isEarlierPriceDayAuthorizedV1(gmvWindowDay: number, priceWindowDay: number, absent?: ReadonlySet<number>, asOfDay?: number): boolean;
export declare function parseGmvHistoricalPriceSelectionV1(input: unknown): GmvHistoricalPriceSelectionV1;
/** @internal tests only: not re-exported from the package index. */
export declare function parseSelection(input: unknown, absent: ReadonlySet<number>, asOfDay: number): GmvHistoricalPriceSelectionV1;
/**
 * An existing aggregate's signed publication and observation-window-end dates
 * identify its fixing day. The original signed assignment and V1/V2 worker
 * selection retain their statement binding; the consuming burn does not
 * redefine it. Selection replay follows the V1 locale or V2 code-unit order
 * in crinkl-proof-validator 3542863ca3cb41103414202247c87523dc274e2d,
 * bin/lib/gmv-price-committee-selection.mjs.
 */
export declare function verifyGmvHistoricalPriceV1(input: VerifyGmvHistoricalPriceInputV1): VerifiedGmvHistoricalPriceV1;
/** @internal tests only: not re-exported from the package index. */
export declare function verifyHistorical(input: VerifyGmvHistoricalPriceInputV1, absent: ReadonlySet<number>, asOfDay: number): VerifiedGmvHistoricalPriceV1;
//# sourceMappingURL=dailyPriceV1.d.ts.map