<?php

declare(strict_types=1);

namespace Udibo\OAuth2;

/** Invokable ICANN and private Public Suffix List snapshot for wildcard redirect checks. */
final readonly class PublicSuffixList
{
    /** @var array<string,true> */
    private array $rules;
    /** Upstream list URL. */
    public string $source;
    /** Snapshot date as YYYY-MM-DD. */
    public string $retrieved;
    /** SHA-256 of the upstream file. */
    public string $sha256;
    /** Number of exact, wildcard and exception rules in the snapshot. */
    public int $ruleCount;

    /** Load the bundled snapshot once for the application. No network requests. */
    public function __construct()
    {
        $raw = file_get_contents(__DIR__ . '/../resources/public-suffix.json');
        if ($raw === false) {
            throw new \RuntimeException('Missing public suffix data');
        }
        /** @var object{source:string,retrieved:string,sha256:string,ruleCount:int,rules:list<string>} $snapshot */
        $snapshot = json_decode($raw, flags: JSON_THROW_ON_ERROR);
        $this->source = $snapshot->source;
        $this->retrieved = $snapshot->retrieved;
        $this->sha256 = $snapshot->sha256;
        $this->ruleCount = $snapshot->ruleCount;
        $this->rules = array_fill_keys($snapshot->rules, true);
        if (count($this->rules) !== $this->ruleCount) {
            throw new \RuntimeException('Incomplete public suffix data');
        }
    }

    /** Treat invalid names and single labels as public suffixes. */
    public function __invoke(string $domain): bool
    {
        if (str_ends_with($domain, '.')) {
            $domain = substr($domain, 0, -1);
        }
        if ($domain === '' || str_ends_with($domain, '.') || !mb_check_encoding($domain, 'UTF-8')) {
            return true;
        }
        $ascii = idn_to_ascii($domain, IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES, INTL_IDNA_VARIANT_UTS46);
        if ($ascii === false || !str_contains($ascii, '.')) {
            return true;
        }
        $labels = explode('.', $ascii);
        $tail = '';
        for ($i = count($labels) - 1; ; --$i) {
            $suffix = $labels[$i] . $tail;
            if (isset($this->rules['!' . $suffix])) {
                return false;
            }
            if ($i === 0) {
                return isset($this->rules[$suffix]) || isset($this->rules['*' . $tail]);
            }
            $tail = '.' . $suffix;
        }
    }
}
