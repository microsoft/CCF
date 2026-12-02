The JavaScript engine now includes three upstream QuickJS fixes.
Calling `next()` on a long chain of iterator helpers throws an `InternalError` at the stack limit, instead of overflowing the native stack and crashing the node.
The execution time limit also stops array functions such as `indexOf()` and `every()` when they are called on an array-like object with a large `length` and no elements.
A direct `eval()` in a function which can see more than 65,534 variables throws a `SyntaxError`, instead of reading and writing the wrong variables.
