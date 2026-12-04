import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import EventsPage from "./page";
import { currentUser, eventDetailForFilters, eventSummaryForFilters, searchEventPage, sessionToken } from "../lib/api";
import { viewer } from "../../tests/fixtures";

vi.mock("../lib/api", () => ({
  currentUser: vi.fn(), sessionToken: vi.fn(), searchEventPage: vi.fn(),
  eventSummaryForFilters: vi.fn(), eventDetailForFilters: vi.fn(),
}));
vi.mock("../components/login-form", () => ({ LoginForm: () => <main>Login form</main> }));
vi.mock("next/navigation", () => ({ usePathname: () => "/events" }));
vi.mock("next/link", () => ({ default: (props: React.ComponentProps<"a">) => <a {...props} /> }));

describe("Events route authentication", () => {
  it("requires a valid human session before requesting any event data", async () => {
    vi.mocked(currentUser).mockResolvedValue({ data: null, error: null });
    const element = await EventsPage({ searchParams: Promise.resolve({}) });
    render(element);
    expect(screen.getByText("Login form")).toBeInTheDocument();
    expect(searchEventPage).not.toHaveBeenCalled();
  });

  it("queries D5 only after validating the existing session", async () => {
    vi.mocked(currentUser).mockResolvedValue({ data: viewer, error: null });
    vi.mocked(sessionToken).mockResolvedValue("server-only-session");
    vi.mocked(searchEventPage).mockResolvedValue({ data: { items: [], next_cursor: null, page_size: 50 }, error: null });
    vi.mocked(eventSummaryForFilters).mockResolvedValue({ data: { total: 0, by_severity: [], by_category: [], by_server: [], by_agent: [] }, error: null });
    vi.mocked(eventDetailForFilters).mockResolvedValue(null as never);
    const element = await EventsPage({ searchParams: Promise.resolve({}) });
    render(element);
    expect(screen.getByRole("heading", { name: "Explorador de eventos" })).toBeInTheDocument();
    expect(searchEventPage).toHaveBeenCalledWith("server-only-session", expect.objectContaining({ date_from: expect.stringMatching(/Z$/), date_to: expect.stringMatching(/Z$/) }), expect.objectContaining({ sort_order: "desc" }));
  });
});
