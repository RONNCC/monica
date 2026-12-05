<?php

declare(strict_types=1);

/*
 * SPDX-FileCopyrightText: 2016-2026 Monica Team and contributors <https://github.com/monicahq/monica/graphs/contributors>
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

namespace Tests\Unit\Models;

use App\Models\ShareLink;
use App\Models\ShareLinkVisit;
use Illuminate\Foundation\Testing\RefreshDatabase;
use PHPUnit\Framework\Attributes\Test;
use Tests\TestCase;

class ShareLinkVisitTest extends TestCase
{
    use RefreshDatabase;

    #[Test]
    public function it_prunes_the_visits_older_than_the_retention_and_keeps_the_count_of_the_link(): void
    {
        $link = ShareLink::factory()->create(['view_count' => 2]);

        $old = ShareLinkVisit::factory()->for($link)->create(['viewed_at' => now()->subDays(91)]);
        $recent = ShareLinkVisit::factory()->for($link)->create(['viewed_at' => now()->subDays(89)]);

        $this->artisan('model:prune', ['--model' => [ShareLinkVisit::class]])->assertSuccessful();

        $this->assertModelMissing($old);
        $this->assertModelExists($recent);
        $this->assertSame(2, $link->refresh()->view_count);
    }

    #[Test]
    public function it_keeps_at_least_a_day_when_the_retention_is_set_to_nothing(): void
    {
        config(['monica.share_link_visit_retention_in_days' => 0]);
        $link = ShareLink::factory()->create();

        $twoDaysAgo = ShareLinkVisit::factory()->for($link)->create(['viewed_at' => now()->subDays(2)]);
        $anHourAgo = ShareLinkVisit::factory()->for($link)->create(['viewed_at' => now()->subHour()]);

        $this->artisan('model:prune', ['--model' => [ShareLinkVisit::class]])->assertSuccessful();

        $this->assertModelMissing($twoDaysAgo);
        $this->assertModelExists($anHourAgo);
    }
}
