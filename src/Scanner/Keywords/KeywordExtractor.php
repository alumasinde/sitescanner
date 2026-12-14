<?php

declare(strict_types=1);

namespace SiteScanner\Scanner\Keywords;

use DOMDocument;
use DOMElement;
use DOMXPath;

/**
 * Extracts the keywords a page targets: 1-3 word phrases scored by where they
 * appear (title > meta description > headings > emphasis > body text).
 */
final class KeywordExtractor
{
    private const STOP = [
        'the' => 1, 'a' => 1, 'an' => 1, 'and' => 1, 'or' => 1, 'but' => 1, 'if' => 1, 'then' => 1,
        'else' => 1, 'when' => 1, 'at' => 1, 'from' => 1, 'by' => 1, 'for' => 1, 'with' => 1,
        'about' => 1, 'against' => 1, 'between' => 1, 'into' => 1, 'through' => 1, 'during' => 1,
        'before' => 1, 'after' => 1, 'above' => 1, 'below' => 1, 'to' => 1, 'of' => 1, 'in' => 1,
        'on' => 1, 'off' => 1, 'over' => 1, 'under' => 1, 'again' => 1, 'further' => 1, 'once' => 1,
        'here' => 1, 'there' => 1, 'all' => 1, 'any' => 1, 'both' => 1, 'each' => 1, 'few' => 1,
        'more' => 1, 'most' => 1, 'other' => 1, 'some' => 1, 'such' => 1, 'no' => 1, 'nor' => 1,
        'not' => 1, 'only' => 1, 'own' => 1, 'same' => 1, 'so' => 1, 'than' => 1, 'too' => 1,
        'very' => 1, 'can' => 1, 'will' => 1, 'just' => 1, 'should' => 1, 'now' => 1, 'is' => 1,
        'are' => 1, 'was' => 1, 'were' => 1, 'be' => 1, 'been' => 1, 'being' => 1, 'have' => 1,
        'has' => 1, 'had' => 1, 'having' => 1, 'do' => 1, 'does' => 1, 'did' => 1, 'doing' => 1,
        'would' => 1, 'could' => 1, 'shall' => 1, 'may' => 1, 'might' => 1, 'must' => 1, 'it' => 1,
        'its' => 1, 'this' => 1, 'that' => 1, 'these' => 1, 'those' => 1, 'i' => 1, 'you' => 1,
        'he' => 1, 'she' => 1, 'we' => 1, 'they' => 1, 'them' => 1, 'his' => 1, 'her' => 1,
        'their' => 1, 'our' => 1, 'your' => 1, 'my' => 1, 'me' => 1, 'him' => 1, 'us' => 1,
        'who' => 1, 'whom' => 1, 'what' => 1, 'which' => 1, 'how' => 1, 'why' => 1, 'where' => 1,
        'as' => 1, 'up' => 1, 'down' => 1, 'out' => 1, 'also' => 1, 'get' => 1, 'got' => 1,
        'let' => 1, 'make' => 1, 'made' => 1, 'see' => 1, 'say' => 1, 'said' => 1, 'new' => 1,
        'one' => 1, 'two' => 1, 'use' => 1, 'used' => 1, 'using' => 1, 'go' => 1, 'going' => 1,
        'come' => 1, 'know' => 1, 'take' => 1, 'way' => 1, 'like' => 1, 'well' => 1, 'back' => 1,
        'much' => 1, 'many' => 1, 'every' => 1, 'per' => 1, 'via' => 1, 'etc' => 1, 'vs' => 1,
        'www' => 1, 'http' => 1, 'https' => 1, 'com' => 1, 'org' => 1, 'net' => 1, 'html' => 1,
        'click' => 1, 'read' => 1, 'learn' => 1, 'find' => 1, 'view' => 1, 'page' => 1, 'site' => 1,
        'website' => 1, 'home' => 1, 'copyright' => 1, 'rights' => 1, 'reserved' => 1, 'menu' => 1,
        'close' => 1, 'open' => 1, 'next' => 1, 'previous' => 1, 'skip' => 1, 'content' => 1,
        'cookie' => 1, 'cookies' => 1, 'accept' => 1, 'privacy' => 1, 'policy' => 1, 'terms' => 1,
        'nbsp' => 1, 'amp' => 1, 'quot' => 1, 'apos' => 1, 'lt' => 1, 'gt' => 1,
    ];

    private const SKIP_TAGS = ['script', 'style', 'noscript', 'template', 'svg'];

    /**
     * @return array{keywords:list<array{keyword:string,score:int,in:list<string>}>,word_count:int}
     */
    public static function extract(string $html, int $limit = 20): array
    {
        $out = ['keywords' => [], 'word_count' => 0];
        if (trim($html) === '') {
            return $out;
        }

        // Block-level tags become line breaks, so "<li>Web Design</li><li>Hosting</li>"
        // reads as two phrases instead of "web designhosting".
        $html = preg_replace(
            '#<(/?)(p|div|li|ul|ol|h[1-6]|br|tr|td|th|table|section|article|header|footer|nav|aside|main|form|button|label|option|dt|dd|blockquote|figcaption)\b#i',
            "\n<$1$2",
            self::toUtf8($html)
        ) ?? $html;

        $doc = new DOMDocument();
        $prev = libxml_use_internal_errors(true);
        $loaded = $doc->loadHTML('<?xml encoding="UTF-8">' . $html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_COMPACT);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if (!$loaded) {
            return $out;
        }
        $xp = new DOMXPath($doc);

        /** @var array<string,int> $scores @var array<string,array<string,true>> $seenIn */
        $scores = [];
        $seenIn = [];
        $collect = static function (string $text, int $weight, string $source) use (&$scores, &$seenIn): void {
            foreach (self::phrases($text) as [$phrase, $multiplier]) {
                $scores[$phrase] = ($scores[$phrase] ?? 0) + $weight * $multiplier;
                $seenIn[$phrase][$source] = true;
            }
        };

        $title = $xp->query('//head/title|//title')->item(0);
        if ($title !== null) {
            $collect((string) $title->textContent, 14, 'title');
        }
        foreach ($xp->query('//meta') as $m) {
            /** @var DOMElement $m */
            if (strtolower($m->getAttribute('name')) === 'description') {
                $collect($m->getAttribute('content'), 10, 'meta description');
            }
        }
        foreach (['h1' => 12, 'h2' => 6, 'h3' => 4] as $tag => $weight) {
            foreach ($xp->query('//' . $tag) as $n) {
                $collect((string) $n->textContent, $weight, $tag);
            }
        }
        foreach (['strong', 'b'] as $tag) {
            foreach ($xp->query('//' . $tag) as $n) {
                $collect((string) $n->textContent, 2, 'emphasis');
            }
        }

        $body = $doc->getElementsByTagName('body')->item(0);
        if ($body !== null) {
            $text = self::visibleText($body);
            $words = array_values(array_filter(
                preg_split('/\s+/u', trim($text)) ?: [],
                static fn (string $w) => (bool) preg_match('/\pL/u', $w)
            ));
            $out['word_count'] = count($words);
            // Keep line breaks: they mark where one block of text ends.
            $collect(mb_substr($text, 0, 120_000), 1, 'content');
        }

        arsort($scores);
        foreach (array_slice($scores, 0, $limit, true) as $kw => $score) {
            $out['keywords'][] = ['keyword' => $kw, 'score' => $score, 'in' => array_keys($seenIn[$kw])];
        }
        return $out;
    }

    /**
     * Yields [phrase, score multiplier]: unigrams ×1, bigrams ×2, trigrams ×3,
     * so the phrases people actually optimise for outrank single words. A
     * phrase may contain one stop-word in the middle ("web design in nairobi"),
     * but must start and end on a real word. Phrases never cross punctuation
     * or line breaks: "Web Design, Business Systems" gives "web design" and
     * "business systems", never "design business".
     * @return list<array{string,int}>
     */
    public static function phrases(string $text): array
    {
        $out = [];
        $segments = preg_split('/[\n\r|,;:.!?&\/()\[\]{}"\x{201C}\x{201D}\x{00AB}\x{00BB}\x{2013}\x{2014}\x{00B7}\x{2022}+=]+|\s-\s/u', mb_strtolower($text)) ?: [];
        foreach ($segments as $segment) {
            foreach (self::segmentPhrases($segment) as $p) {
                $out[] = $p;
            }
        }
        return $out;
    }

    /** @return list<array{string,int}> */
    private static function segmentPhrases(string $segment): array
    {
        $tokens = array_values(array_filter(
            preg_split('/[^\p{L}\p{N}\'-]+/u', $segment) ?: [],
            static fn (string $t) => $t !== '' && preg_match('/\pL/u', $t)
        ));
        $out = [];
        $n = count($tokens);
        $word = static fn (string $t): bool => !isset(self::STOP[$t]) && mb_strlen($t) >= 3;
        for ($i = 0; $i < $n; $i++) {
            $t = $tokens[$i];
            if (!$word($t)) {
                continue;
            }
            $out[] = [$t, 1];
            $t2 = $tokens[$i + 1] ?? null;
            $t3 = $tokens[$i + 2] ?? null;
            if ($t2 !== null && !isset(self::STOP[$t2]) && mb_strlen($t2) >= 2) {
                $out[] = ["$t $t2", 2];
                if ($t3 !== null && !isset(self::STOP[$t3]) && mb_strlen($t3) >= 2) {
                    $out[] = ["$t $t2 $t3", 3];
                }
            } elseif ($t3 !== null && $word($t3)) {
                $out[] = ["$t $t2 $t3", 3];
            }
        }
        return $out;
    }

    /** Text of a node with scripts, styles and other non-visible tags removed. */
    private static function visibleText(DOMElement $node): string
    {
        foreach (self::SKIP_TAGS as $tag) {
            foreach (iterator_to_array($node->getElementsByTagName($tag)) as $n) {
                $n->parentNode?->removeChild($n);
            }
        }
        return (string) $node->textContent;
    }

    private static function toUtf8(string $html): string
    {
        if (mb_check_encoding($html, 'UTF-8')) {
            return $html;
        }
        $converted = @mb_convert_encoding($html, 'UTF-8', 'Windows-1252');
        return is_string($converted) ? $converted : $html;
    }
}
