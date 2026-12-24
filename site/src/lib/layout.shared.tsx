import type { BaseLayoutProps } from "fumadocs-ui/layouts/shared";
import { appName, basePath, repoUrl } from "./shared";

export function baseOptions(): BaseLayoutProps {
  return {
    nav: {
      title: (
        <>
          <img src={`${basePath}/logo.svg`} alt="" width={30} height={30} />
          {appName}
        </>
      ),
    },
    githubUrl: repoUrl,
  };
}
