/*
This file is part of SafeGram, a security-focused fork of Telegram Desktop.
Licensed under GNU GPL v3.
*/
#pragma once

namespace Window {
class SessionController;
} // namespace Window

namespace SafeGram {

void CheckForUpdates(
	not_null<Window::SessionController*> controller,
	bool silentIfUpToDate = false);

} // namespace SafeGram
