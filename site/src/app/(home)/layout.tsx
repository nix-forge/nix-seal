import { HomeLayout } from "fumadocs-ui/layouts/home";
import { baseOptions } from "@/lib/layout.shared";

export default function Layout({ children }: LayoutProps<"/">) {
  return (
    <HomeLayout
      {...baseOptions()}
      links={[
        { text: "Quick start", url: "/docs/quick-start" },
        { text: "Recipes", url: "/docs/recipes/home-server" },
        { text: "Compare", url: "/docs/concepts/comparison" },
        { text: "Security", url: "/docs/concepts/security" },
        { text: "Options", url: "/docs/reference/options" },
      ]}
    >
      {children}
    </HomeLayout>
  );
}
