// SPDX-License-Identifier: AGPL-3.0-or-later
#pragma once

#include <algorithm>
#include <array>
#include <string_view>

namespace offline_pws {
struct Reference {
    std::string_view country;
    std::string_view system;
    const char* russian;
    const char* english;
    const char* url;
};

// Countries and official documentation shown by the offline diagnostics UI.
inline constexpr std::array<Reference, 6> references{{
    {"DE", "DE-Alert", "Германия", "Germany",
     "https://www.bbk.bund.de/DE/Warnung-Vorsorge/Warnung-in-Deutschland/So-werden-Sie-gewarnt/Cell-Broadcast/cell-broadcast_node.html"},
    {"NL", "NL-Alert", "Нидерланды", "Netherlands", "https://www.nl-alert.nl/english"},
    {"FR", "FR-Alert", "Франция", "France",
     "https://www.interieur.gouv.fr/actualites/actualites-du-ministere/tout-savoir-sur-dispositif-national-fr-alert"},
    {"ES", "ES-Alert", "Испания", "Spain", "https://www.proteccioncivil.es/coordinacion/redes/ran/public-warning-system"},
    {"IT", "IT-alert", "Италия", "Italy", "https://www.it-alert.gov.it/en/how-it-works/"},
    {"GB", "UK Emergency Alerts", "Великобритания", "United Kingdom", "https://www.gov.uk/alerts/how-alerts-work"},
}};

inline const Reference* find(std::string_view country)
{
    const auto it = std::find_if(references.begin(), references.end(), [country](const Reference& reference) {
        return reference.country == country;
    });
    return it == references.end() ? nullptr : &*it;
}
}
