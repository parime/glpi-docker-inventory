<?php

/**
 * -------------------------------------------------------------------------
 * Docker Inventory plugin for GLPI
 * Copyright (C) 2026 Vincent GUILLOTTE
 * https://github.com/parime/glpi-docker-inventory
 * -------------------------------------------------------------------------
 * LICENSE
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version. See LICENSE for the full text.
 * -------------------------------------------------------------------------
 */

declare(strict_types=1);

namespace GlpiPlugin\Dockerinventory\Console;

use GlpiPlugin\Dockerinventory\Install\Backup;
use GlpiPlugin\Dockerinventory\Install\BackupException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Output\OutputInterface;

/** Sauvegarde à la demande : php bin/console plugins:dockerinventory:backup:create */
final class BackupCreateCommand extends AbstractBackupCommand
{
    protected function configure(): void
    {
        parent::configure();
        $this->setName('plugins:dockerinventory:backup:create');
        $this->setDescription(__('Sauvegarder les données du plugin', 'dockerinventory'));
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        try {
            $name = $this->backup()->create(Backup::REASON_MANUAL);
        } catch (BackupException $e) {
            $this->error(__('Échec de la sauvegarde : %s', 'dockerinventory'), $e);

            return Command::FAILURE;
        }
        $output->writeln('<info>' . sprintf(
            __('Sauvegarde écrite : %s', 'dockerinventory'),
            self::escape($this->backup()->directory . '/' . $name),
        ) . '</info>');

        return Command::SUCCESS;
    }
}
