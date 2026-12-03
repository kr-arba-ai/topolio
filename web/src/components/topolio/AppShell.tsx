import { UserMenu } from '../SiteParts';
import { TopolioBrand } from './TopolioBrand';
import '../../styles/topolio.css';
import '../../styles/workspaces.css';

/**
 * Frame for logged-in pages outside the editor (workspace list, missing workspace).
 * Same fonts, colours and brand as the main page, but a still background:
 * no moving network, orbs or pulsing logo, so the work stays in focus.
 */
export function AppShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="tp tp-app">
      <div className="tp-app-backdrop" aria-hidden="true" />
      <header className="tp-header tp-app-header">
        <div className="tp-container tp-header-row">
          <TopolioBrand to="/workspaces" />
          <nav className="tp-nav">
            <UserMenu />
          </nav>
        </div>
      </header>
      <main className="tp-container tp-app-main">{children}</main>
    </div>
  );
}
