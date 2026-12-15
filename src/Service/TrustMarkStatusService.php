<?php

declare(strict_types=1);

namespace SimpleSAML\Module\oidanchor\Service;

use SimpleSAML\Module\oidanchor\Entity\IssuedTrustMark;
use SimpleSAML\Module\oidanchor\Repository\IssuedTrustMarkRepository;
use SimpleSAML\Module\oidanchor\Repository\TrustMarkSubjectRepository;
use SimpleSAML\OpenID\Codebooks\TrustMarkStatusEnum;

/**
 * Answers Trust Mark status queries against the TA's issued-marks registry.
 *
 * The persisted registry is authoritative for the status decision. When the caller supplies
 * the full Trust Mark JWT, it must match an issued row exactly: the registry only holds marks
 * this TA signed, so an exact match proves issuance without trusting anything in the token.
 * The response only ever carries the stored JWT, never the caller's input.
 *
 * Since the issuance-spec model landed, a subject row may also withdraw eligibility: a mark
 * whose subject is no longer `active` reports as revoked even if its issued row still says
 * active (the two are kept in step by TrustMarkIssuanceService, this is the safety net).
 */
class TrustMarkStatusService
{
    public function __construct(
        private readonly IssuedTrustMarkRepository $issuedRepository,
        private readonly ?TrustMarkSubjectRepository $subjectRepository = null,
    ) {
    }


    /**
     * Resolve the status of a Trust Mark.
     *
     * Provide either (trust_mark_type + sub) or the full jwt. When jwt is supplied it identifies
     * the exact issued mark, and its registry row takes precedence over any trust_mark_type/sub
     * arguments.
     *
     * @return array{
     *     status: string,
     *     active: bool,
     *     trust_mark_type: ?string,
     *     sub: ?string,
     *     iat: ?int,
     *     exp: ?int,
     *     revoked_at: ?int,
     *     reason: ?string,
     *     trust_mark: ?string,
     *     message: ?string
     * }
     */
    public function getStatus(?string $trustMarkType, ?string $sub, ?string $jwt = null): array
    {
        if ($jwt !== null && $jwt !== '') {
            $row = $this->issuedRepository->findByJwt($jwt);

            if ($row === null) {
                return $this->result(
                    TrustMarkStatusEnum::Invalid,
                    $trustMarkType,
                    $sub,
                    message: 'Trust Mark was not issued by this Trust Anchor.',
                );
            }

            return $this->statusOf($row);
        }

        if ($trustMarkType === null || $trustMarkType === '' || $sub === null || $sub === '') {
            return $this->result(
                TrustMarkStatusEnum::Invalid,
                $trustMarkType,
                $sub,
                message: 'trust_mark_type and sub are required.',
            );
        }

        $row = $this->issuedRepository->findLatest($trustMarkType, $sub);

        if ($row === null) {
            return $this->result(
                TrustMarkStatusEnum::Invalid,
                $trustMarkType,
                $sub,
                message: 'No such Trust Mark has been issued by this Trust Anchor.',
            );
        }

        return $this->statusOf($row);
    }


    /**
     * @return array{
     *     status: string, active: bool, trust_mark_type: ?string, sub: ?string,
     *     iat: ?int, exp: ?int, revoked_at: ?int, reason: ?string, trust_mark: ?string, message: ?string
     * }
     */
    private function statusOf(IssuedTrustMark $row): array
    {
        if ($row->status === 'revoked') {
            return $this->result(
                TrustMarkStatusEnum::Revoked,
                $row->trustMarkType,
                $row->sub,
                iat: $row->iat,
                exp: $row->exp,
                revokedAt: $row->revokedAt,
                reason: $row->revocationReason,
                trustMark: $row->jwt,
            );
        }

        if ($row->exp !== null && $row->exp <= time()) {
            return $this->result(
                TrustMarkStatusEnum::Expired,
                $row->trustMarkType,
                $row->sub,
                iat: $row->iat,
                exp: $row->exp,
                trustMark: $row->jwt,
            );
        }

        // The issuance-spec subject withdraws eligibility independently of the issued row.
        $subject = $this->subjectRepository?->findByTypeAndEntity($row->trustMarkType, $row->sub);
        if ($subject !== null && $subject['status'] !== 'active') {
            return $this->result(
                TrustMarkStatusEnum::Revoked,
                $row->trustMarkType,
                $row->sub,
                iat: $row->iat,
                exp: $row->exp,
                reason: sprintf('subject status is "%s"', (string) $subject['status']),
                trustMark: $row->jwt,
            );
        }

        return $this->result(
            TrustMarkStatusEnum::Active,
            $row->trustMarkType,
            $row->sub,
            iat: $row->iat,
            exp: $row->exp,
            trustMark: $row->jwt,
        );
    }


    /**
     * @return array{
     *     status: string, active: bool, trust_mark_type: ?string, sub: ?string,
     *     iat: ?int, exp: ?int, revoked_at: ?int, reason: ?string, trust_mark: ?string, message: ?string
     * }
     */
    private function result(
        TrustMarkStatusEnum $status,
        ?string $trustMarkType,
        ?string $sub,
        ?int $iat = null,
        ?int $exp = null,
        ?int $revokedAt = null,
        ?string $reason = null,
        ?string $trustMark = null,
        ?string $message = null,
    ): array {
        return [
            'status'          => $status->value,
            'active'          => $status->isValid(),
            'trust_mark_type' => $trustMarkType,
            'sub'             => $sub,
            'iat'             => $iat,
            'exp'             => $exp,
            'revoked_at'      => $revokedAt,
            'reason'          => $reason,
            'trust_mark'      => $trustMark,
            'message'         => $message,
        ];
    }
}
