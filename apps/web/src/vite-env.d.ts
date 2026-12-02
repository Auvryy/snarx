/// <reference types="vite/client" />

declare module "*.snarx?raw" {
  const content: string;
  export default content;
}
