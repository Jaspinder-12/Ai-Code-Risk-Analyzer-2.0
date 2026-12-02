import firebaseRulesPlugin from '@firebase/eslint-plugin-security-rules';

export default [
  {
    ignores: ['dist/**/*', 'node_modules/**/*', 'bin/**/*', 'target/**/*'],
  },
  firebaseRulesPlugin.configs['flat/recommended'],
];
