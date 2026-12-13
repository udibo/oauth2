<?php

declare(strict_types=1);

use Udibo\OAuth2\{BasicAuth, Scope, RedirectUri, Text, ResourceIndicator, NetworkAddress};

require __DIR__ . '/../vendor/autoload.php';

$end = hrtime(true) + (int) ($argv[1] ?? 30) * 1_000_000_000;
$random = new Random\Randomizer();
$count = 0;
do {
    $input = $random->getBytes($random->getInt(1, 512));
    foreach ([$input, urlencode($input), 'xn--' . bin2hex($input)] as $value) {
        BasicAuth::parse('Basic ' . base64_encode($value));
        Text::form('a=' . $value . '&a=0');
        RedirectUri::match(['https://*.example.com/auth'], "https://$value.example.com/auth", static fn() => false);
        ResourceIndicator::valid("https://[$value]/");
        NetworkAddress::normalize($value);
        try {
            $scope = new Scope($value);
            if (!$scope->equals(new Scope((string) $scope))) {
                throw new RuntimeException('Scope round trip failed');
            }
        } catch (InvalidArgumentException) {
            // Invalid scope syntax is a documented parser outcome.
        }
        ++$count;
    }
} while (hrtime(true) < $end);
echo "Checked $count inputs\n";
