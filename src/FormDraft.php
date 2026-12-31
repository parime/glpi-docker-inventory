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

namespace GlpiPlugin\Dockerinventory;

/**
 * Saisie d'un réglage refusé, gardée dans la session de la personne pour être rendue une seule fois par le
 * formulaire, qui l'échappe comme toute valeur. Aucun secret : ces formulaires n'en contiennent pas.
 */
final class FormDraft
{
    private const SESSION_KEY = 'plugin_dockerinventory_form_draft';

    /**
     * @param array<mixed> $values
     */
    public static function keep(string $form, array $values): void
    {
        unset($values['_glpi_csrf_token']);
        $_SESSION[self::SESSION_KEY] = ['form' => $form, 'values' => $values];
    }

    /**
     * Saisie gardée pour ce formulaire, puis oubliée ; vide s'il n'y en a pas.
     *
     * @return array<mixed>
     */
    public static function take(string $form): array
    {
        $draft = $_SESSION[self::SESSION_KEY] ?? null;
        if (!is_array($draft) || ($draft['form'] ?? '') !== $form) {
            return [];
        }
        unset($_SESSION[self::SESSION_KEY]);

        return is_array($draft['values'] ?? null) ? $draft['values'] : [];
    }

    /**
     * Texte saisi, sinon la valeur enregistrée.
     *
     * @param array<mixed> $values
     */
    public static function text(array $values, string $name, string $saved): string
    {
        return is_scalar($values[$name] ?? null) ? (string) $values[$name] : $saved;
    }
}
