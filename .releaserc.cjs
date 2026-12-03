// semantic-release decides the version from conventional commits, pushes the
// tag and makes the GitHub release. The later jobs of
// .github/workflows/release.yml then build that tag: the wsh binaries, attached
// to the release, the image and the charts.

const types = [
  {type: 'feat', section: 'Features'},
  {type: 'fix', section: 'Bug Fixes'},
  {type: 'perf', section: 'Performance Improvements'},
  {type: 'revert', section: 'Reverts'},
  {type: 'refactor', section: 'Code Refactoring'},
  {type: 'docs', section: 'Documentation'},
  {type: 'style', section: 'Styles'},
  {type: 'chore', section: 'Miscellaneous Chores'},
  {type: 'test', section: 'Tests'},
  {type: 'build', section: 'Build System'},
  {type: 'ci', section: 'Continuous Integration'},
];

module.exports = {
  branches: ['main'],
  tagFormat: 'v${version}',
  plugins: [
    [
      '@semantic-release/commit-analyzer',
      {
        preset: 'conventionalcommits',
        // Every commit on main ships: breaking -> major, feat -> minor, the
        // rest -> patch.
        releaseRules: [
          {breaking: true, release: 'major'},
          {type: 'feat', release: 'minor'},
          {release: 'patch'},
        ],
      },
    ],
    [
      '@semantic-release/release-notes-generator',
      {
        preset: 'conventionalcommits',
        presetConfig: {types},
        writerOpts: {groupBy: 'type', commitGroupsSort: 'title', commitsSort: 'header'},
      },
    ],
    [
      '@semantic-release/github',
      {
        // No comments or labels on issues: the job may only write contents.
        // Not the *Condition options: the plugin version in the release
        // action still looks for issues with those, and fails.
        successComment: false,
        failComment: false,
        releasedLabels: false,
      },
    ],
  ],
};
