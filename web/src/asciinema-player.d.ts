declare module "asciinema-player" {
  export function create(src: string | { url: string }, element: HTMLElement, options?: Record<string, unknown>): { dispose(): void }
}
