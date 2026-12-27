/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

#include "data/data_peer_id.h"
#include "settings/settings_type.h"

class HistoryItem;

namespace Window {
class SessionController;
} // namespace Window

namespace Settings {

[[nodiscard]] Type SafeGramId();

} // namespace Settings

namespace SafeGram {

void ShowEditHistoryBox(
	not_null<Window::SessionController*> controller,
	not_null<HistoryItem*> item);

void ShowAddBookmarkBox(
	not_null<Window::SessionController*> controller,
	not_null<HistoryItem*> item);

void ShowBookmarksBox(
	not_null<Window::SessionController*> controller);

void ShowDeletedArchiveBox(
	not_null<Window::SessionController*> controller,
	PeerId filterPeer = PeerId(0));

} // namespace SafeGram
