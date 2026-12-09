#pragma once

namespace lablte {
enum class Language { russian, english };
inline Language language = Language::russian;

template <typename Char>
const Char* tr(const Char* russian, const Char* english)
{
    return language == Language::english ? english : russian;
}
}
