/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include "ui/text/text_entity.h"

#include <QtCore/QString>

class PeerData;

namespace Window {
class SessionController;
} // namespace Window

namespace SafeGram {

[[nodiscard]] QString StripZalgo(const QString &text);
[[nodiscard]] TextWithEntities ApplyMessageFilters(
	TextWithEntities text,
	bool applyZalgo,
	bool applyRegex);

void ShowRegexFiltersBox(not_null<Window::SessionController*> controller);
void ShowEditAliasBox(
	not_null<Window::SessionController*> controller,
	not_null<PeerData*> peer);
void ShowLocalPinsBox(not_null<Window::SessionController*> controller);

} // namespace SafeGram
